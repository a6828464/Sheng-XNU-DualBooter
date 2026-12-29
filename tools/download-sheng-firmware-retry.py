#!/usr/bin/env python3
"""Download the requested sheng fastboot archive with resumable HTTP ranges.

Hardened fork for the Mac mini build runner: Python urllib on this host can
reproducibly fail the TLS handshake with the Aliyun OSS endpoint, while curl
works.  Both the probe and every range transfer therefore use curl.  The
archive format, resume state, chunking, and integrity checks are unchanged.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import threading
import time

import tomllib

ROOT = Path(__file__).resolve().parents[1]
DEVICE = Path(os.environ.get('UNIXNU_DEVICE') or ROOT)
directory = DEVICE / '.cache/firmware/sheng'
BOARD = DEVICE / 'board.toml'
image = tomllib.load(open(BOARD, 'rb'))['firmware']['image']
URL, MD5 = image['url'], image['md5']
fingerprint_manifest = json.loads((DEVICE / 'firmware/fingerprint/manifest.json').read_text())
fingerprint_dir = DEVICE / '.cache/firmware/qcom/sm8550/sheng'
CURL = os.environ.get('CURL_BIN', 'curl')


def fingerprint_tas_ready():
    for name, expected in fingerprint_manifest['files'].items():
        path = fingerprint_dir / name
        if not path.is_file():
            return False
        data = path.read_bytes()
        allowed = [expected['sha256']] + list(expected.get('alt_sha256', []))
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() not in allowed:
            return False
    return True


retained = directory / 'porting-inputs.json'
if retained.is_file():
    record = json.loads(retained.read_text())
    if (record.get('archive_deleted') and record.get('source_url') == URL
            and record.get('archive_sha256') == image['sha256'] and fingerprint_tas_ready()):
        print(f'firmware inputs already extracted from {URL.rsplit("/", 1)[1]}')
        raise SystemExit(0)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--connections', type=int, default=32)
args = parser.parse_args()
if not 1 <= args.connections <= 64:
    parser.error('Use between 1 and 64 connections')
directory.mkdir(parents=True, exist_ok=True)
target = directory / URL.rsplit('/', 1)[1]
partial = target.with_suffix('.tgz.part')
state_path = target.with_suffix('.tgz.ranges.json')
chunk_size = 8 * 1024 * 1024


def curl_probe():
    """Return (archive size, ETag) using curl rather than Python urllib TLS."""
    body = directory / f'.probe-{os.getpid()}.body'
    headers = directory / f'.probe-{os.getpid()}.headers'
    try:
        for attempt in range(10):
            try:
                body.unlink(missing_ok=True)
                headers.unlink(missing_ok=True)
                command = [CURL, '--fail', '--silent', '--show-error', '--location',
                           '--connect-timeout', '20', '--max-time', '45',
                           '--retry', '3', '--retry-all-errors', '--retry-delay', '1',
                           '--header', 'Range: bytes=0-0', '--dump-header', str(headers),
                           '--output', str(body), URL]
                result = subprocess.run(command, capture_output=True, text=True)
                if result.returncode:
                    raise RuntimeError(f'curl probe exit {result.returncode}: {result.stderr.strip()}')
                raw_headers = headers.read_text(errors='replace')
                blocks = [block for block in re.split(r'\r?\n\r?\n', raw_headers) if block.strip()]
                final = blocks[-1].splitlines() if blocks else []
                status = next((line.strip() for line in final if line.upper().startswith('HTTP/')), '')
                fields = {}
                for line in final:
                    if ':' in line:
                        key, value = line.split(':', 1)
                        fields[key.strip().lower()] = value.strip()
                match = re.fullmatch(r'bytes 0-0/(\d+)', fields.get('content-range', ''))
                if (not re.search(r'\s206(?:\s|$)', status) or not match
                        or body.read_bytes() != b'\x1f'):
                    raise SystemExit('Expected a ranged gzip response; refusing a whole-body fallback')
                return int(match[1]), fields.get('etag')
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                body.unlink(missing_ok=True)
                headers.unlink(missing_ok=True)
                if attempt == 9:
                    raise
                delay = min(8.0, 1.0 + 0.75 * attempt)
                print(f'Firmware probe attempt {attempt + 1} failed ({exc}); retrying in {delay:.1f}s', flush=True)
                time.sleep(delay)
    finally:
        body.unlink(missing_ok=True)
        headers.unlink(missing_ok=True)


# A pre-warmed, hash-verified target can be consumed without any network I/O.
if target.is_file() and target.stat().st_size > 0:
    size = target.stat().st_size
    etag = None
    state_path.unlink(missing_ok=True)
else:
    size, etag = curl_probe()
count = (size + chunk_size - 1) // chunk_size
state = {'url': URL, 'bytes': size, 'etag': etag, 'chunk_bytes': chunk_size, 'completed': {}}
if state_path.exists():
    previous = json.loads(state_path.read_text())
    if any(previous.get(key) != state[key] for key in ('url', 'bytes', 'etag', 'chunk_bytes')):
        raise SystemExit('Resume metadata differs; preserve it for inspection before restarting')
    if target.exists() or partial.exists():
        state = previous
if target.exists():
    partial = target
elif state['completed'] and not partial.exists():
    raise SystemExit('Resume state exists without its archive')
descriptor = os.open(partial, os.O_RDWR | os.O_CREAT, 0o600)
try:
    os.ftruncate(descriptor, size)
except OSError:
    os.close(descriptor)
    raise
lock = threading.Lock()
stop = threading.Event()


def persist():
    temporary = state_path.with_suffix('.json.tmp')
    temporary.write_text(json.dumps(state, indent=2) + '\n')
    temporary.replace(state_path)


def fetch(index):
    begin = index * chunk_size
    end = min(size, begin + chunk_size)
    expected = end - begin
    temporary = directory / f'.{target.name}.chunk-{index}-{os.getpid()}-{threading.get_ident()}.tmp'
    for attempt in range(10):
        if stop.is_set():
            raise RuntimeError('Download cancelled after another range failed')
        try:
            temporary.unlink(missing_ok=True)
            command = [CURL, '--fail', '--silent', '--show-error', '--location',
                       '--connect-timeout', '20', '--max-time', '180',
                       '--retry', '2', '--retry-all-errors', '--retry-delay', '1',
                       '--header', f'Range: bytes={begin}-{end - 1}',
                       '--output', str(temporary)]
            if etag:
                command += ['--header', f'If-Match: {etag}']
            command.append(URL)
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError(f'curl exit {result.returncode}: {result.stderr.strip()}')
            if not temporary.is_file() or temporary.stat().st_size != expected:
                actual = temporary.stat().st_size if temporary.is_file() else -1
                raise RuntimeError(f'range size mismatch: expected {expected}, got {actual}')
            digest = hashlib.sha256()
            position = begin
            with temporary.open('rb') as source:
                while blob := source.read(1024 * 1024):
                    digest.update(blob)
                    written = 0
                    while written < len(blob):
                        written += os.pwrite(descriptor, blob[written:], position + written)
                    position += len(blob)
            if position != end:
                raise RuntimeError('short read while committing range')
            temporary.unlink(missing_ok=True)
            with lock:
                state['completed'][str(index)] = digest.hexdigest()
                if len(state['completed']) % 8 == 0 or len(state['completed']) >= count - 32:
                    persist()
            return expected
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            temporary.unlink(missing_ok=True)
            if attempt == 9:
                stop.set()
                raise
            delay = min(8.0, 0.5 * (2 ** min(attempt, 5))) + random.uniform(0.0, 0.5)
            print(f'Range {index} attempt {attempt + 1} failed ({exc}); retrying in {delay:.1f}s', flush=True)
            time.sleep(delay)


try:
    pending = []
    for index in range(count):
        previous_hash = state['completed'].get(str(index))
        if previous_hash:
            digest = hashlib.sha256()
            remaining = min(chunk_size, size - index * chunk_size)
            position = index * chunk_size
            while remaining:
                blob = os.pread(descriptor, min(1024 * 1024, remaining), position)
                if not blob:
                    raise RuntimeError('existing archive ended while checking resume ranges')
                digest.update(blob)
                position += len(blob)
                remaining -= len(blob)
            if digest.hexdigest() == previous_hash:
                continue
            del state['completed'][str(index)]
        pending.append(index)
    persist()
    started = time.monotonic()
    last = started
    received = 0
    print(f'{size / 1024**3:.2f} GiB; {args.connections} curl connections; {len(pending)}/{count} ranges pending', flush=True)
    if partial != target:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.connections) as executor:
            futures = [executor.submit(fetch, index) for index in pending]
            for future in concurrent.futures.as_completed(futures):
                received += future.result()
                now = time.monotonic()
                if now - last >= 10:
                    elapsed = max(now - started, 0.001)
                    print(f'{len(state["completed"])}/{count} ranges; {received / 1024**2 / elapsed:.1f} MiB/s', flush=True)
                    last = now
finally:
    with lock:
        persist()
    os.close(descriptor)
md5 = hashlib.md5()
sha256 = hashlib.sha256()
with partial.open('rb') as archive:
    while blob := archive.read(4 * 1024 * 1024):
        md5.update(blob)
        sha256.update(blob)
if md5.hexdigest() != MD5:
    raise SystemExit(f'Archive MD5 mismatch: {md5.hexdigest()}')
if sha256.hexdigest() != image['sha256']:
    raise SystemExit(f'Archive SHA-256 mismatch: {sha256.hexdigest()}')
state.update(md5=md5.hexdigest(), sha256=sha256.hexdigest(), verified=True)
persist()
if partial != target:
    partial.replace(target)
print(f'Verified archive: {target.name}; SHA-256 {sha256.hexdigest()}', flush=True)
