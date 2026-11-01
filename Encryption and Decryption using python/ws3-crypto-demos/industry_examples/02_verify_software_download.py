"""
Industry example: verifying a software download with a SHA-256 checksum.

Analogy
    A tamper-evident seal on a medicine bottle. The manufacturer tells you
    what the seal should look like. If the seal on your bottle is different,
    you do not take the medicine.

Where this happens in industry
    - Linux distributions (Ubuntu, Debian) publish SHA256SUMS files.
    - Python's pip checks package hashes with --require-hashes.
    - Docker images are identified by their sha256 digest.
    - Supply-chain attacks (for example the 2020 SolarWinds incident) are why
      integrity checks on software matter.

Scenario
    A vendor publishes an installer and its SHA-256 checksum on their website.
    One user downloads the genuine file. Another downloads a copy from a
    mirror that has been modified with malware. Only the checksum catches it.

Run (from inside the industry_examples folder)
    python 02_verify_software_download.py
"""

import hashlib
from pathlib import Path

folder: Path = Path(__file__).parent

genuine: Path = folder / "app_installer_v2.1.bin"
genuine.write_bytes(b"APP-INSTALLER-V2.1" + bytes(range(256)) * 400)

published_checksum: str = hashlib.sha256(genuine.read_bytes()).hexdigest()
(folder / "SHA256SUMS").write_text(f"{published_checksum}  app_installer_v2.1.bin\n")
print("Vendor publishes SHA256SUMS:")
print(f"  {published_checksum}  app_installer_v2.1.bin\n")

malicious: Path = folder / "app_installer_v2.1_mirror.bin"
malicious.write_bytes(genuine.read_bytes() + b"<hidden malware payload>")

listing: str = (folder / "SHA256SUMS").read_text().split()[0]
for download in [genuine, malicious]:
    sha256 = hashlib.sha256()
    with download.open("rb") as handle:
        chunk: bytes = handle.read(4096)
        while chunk:
            sha256.update(chunk)
            chunk = handle.read(4096)
    computed: str = sha256.hexdigest()
    verdict: str = "OK, safe to install" if computed == listing else "MISMATCH, do NOT install"
    print(f"{download.name}")
    print(f"  computed : {computed}")
    print(f"  verdict  : {verdict}\n")

print("Equivalent terminal commands:")
print("  Linux/macOS : sha256sum app_installer_v2.1.bin")
print("  Windows     : certutil -hashfile app_installer_v2.1.bin SHA256")

for leftover in [genuine, malicious, folder / "SHA256SUMS"]:
    leftover.unlink()
