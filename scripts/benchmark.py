#!/usr/bin/env python3
"""Benchmark Flockroot block proofs over prefixes of an authorization set."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time


def timed(command):
    start = time.perf_counter()
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    return time.perf_counter() - start


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", required=True)
    parser.add_argument("--authorizations", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--sizes", default="1,2,4,8,16")
    parser.add_argument("--profile", choices=("fast", "slim", "secure"), default="fast")
    args = parser.parse_args()

    authorizations = json.loads(args.authorizations.read_text())
    sizes = [int(size) for size in args.sizes.split(",")]
    results = []
    with tempfile.TemporaryDirectory(prefix="flockroot-benchmark-") as directory:
        directory = Path(directory)
        for size in sizes:
            if size > len(authorizations):
                raise ValueError(f"requested {size} statements, only {len(authorizations)} available")
            authorization_path = directory / f"authorizations-{size}.json"
            proof_path = directory / f"proof-{size}.bin"
            authorization_path.write_text(json.dumps(authorizations[:size]))
            prove_seconds = timed([
                args.cli,
                "prove-block",
                "--authorizations",
                str(authorization_path),
                "--output",
                str(proof_path),
                "--profile",
                args.profile,
            ])
            verify_seconds = timed([
                args.cli,
                "verify-block",
                "--authorizations",
                str(authorization_path),
                "--proof",
                str(proof_path),
                "--profile",
                args.profile,
            ])
            results.append({
                "statements": size,
                "proof_bytes": proof_path.stat().st_size,
                "prove_seconds": prove_seconds,
                "verify_seconds": verify_seconds,
            })
            print(json.dumps(results[-1], sort_keys=True), flush=True)
    args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
