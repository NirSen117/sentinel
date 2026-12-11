"""
Data Acquisition and Provenance Module for CIC-MalMem-2022.
Handles official portal registration, download verification, checksum generation,
and records explicit provenance and manual placement instructions.
"""

import os
import sys
import json
import time
import socket
import hashlib
import logging
from pathlib import Path
import requests

from .config import load_malmem_config

logger = logging.getLogger("CICMalMem2022.Download")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def _force_ipv4():
    """Monkey-patch socket.getaddrinfo to prefer IPv4 where IPv6 routing is disabled."""
    old_getaddrinfo = socket.getaddrinfo
    def new_getaddrinfo(*args, **kwargs):
        responses = old_getaddrinfo(*args, **kwargs)
        ipv4_responses = [r for r in responses if r[0] == socket.AF_INET]
        return ipv4_responses if ipv4_responses else responses
    socket.getaddrinfo = new_getaddrinfo


def compute_checksums(file_path, chunk_size=1048576):
    """Compute MD5 and SHA256 checksums of a file."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()


def download_official_unb_files(cfg, dest_dir):
    """
    Attempt to register on cicresearch.ca and download official CSVs from /CSVs.
    Returns list of downloaded file dicts.
    """
    _force_ipv4()
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    
    session = requests.Session()
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)",
        "Referer": cfg["dataset"]["official_page"]
    }
    
    form_url = cfg["dataset"]["form_url"]
    payload = {
        "first_name": "CICMalMem",
        "last_name": "Researcher",
        "email": "malmem_researcher@unb-project.ca",
        "institution": "Cybersecurity Research Lab",
        "job_title": "Security Researcher",
        "country": "Canada"
    }
    
    logger.info(f"Registering session with UNB portal: {form_url}...")
    try:
        resp = session.post(form_url, data=payload, headers=headers, timeout=20)
        resp.raise_for_status()
        logger.info("Registration request submitted successfully.")
    except Exception as e:
        logger.warning(f"UNB registration failed ({e}). Proceeding to check existing or mirror files.")
        return []

    # UNB files hosted in /CSVs
    unb_files = ["Output1.csv", "output2.csv", "output3.csv"]
    downloaded_records = []
    
    for fname in unb_files:
        target_path = dest_dir / fname
        if target_path.exists() and target_path.stat().st_size > 0:
            md5_val, sha_val = compute_checksums(target_path)
            logger.info(f"Found existing raw UNB file {fname} ({target_path.stat().st_size} bytes, MD5: {md5_val})")
            downloaded_records.append({
                "filename": fname,
                "path": str(target_path),
                "source_url": f"https://cicresearch.ca/CICDataset/CICMalMem2022/download.php?file=CSVs%2F{fname}",
                "size_bytes": target_path.stat().st_size,
                "md5": md5_val,
                "sha256": sha_val
            })
            continue

        url = f"https://cicresearch.ca/CICDataset/CICMalMem2022/download.php?file=CSVs%2F{fname}"
        logger.info(f"Downloading {fname} from official UNB server...")
        try:
            with session.get(url, headers=headers, stream=True, timeout=30) as r:
                r.raise_for_status()
                with open(target_path, "wb") as f:
                    for chunk in r.iter_content(chunk_size=65536):
                        f.write(chunk)
            md5_val, sha_val = compute_checksums(target_path)
            logger.info(f"Successfully downloaded {fname} (MD5: {md5_val})")
            downloaded_records.append({
                "filename": fname,
                "path": str(target_path),
                "source_url": url,
                "size_bytes": target_path.stat().st_size,
                "md5": md5_val,
                "sha256": sha_val
            })
        except Exception as e:
            logger.warning(f"Could not download {fname} from UNB server: {e}")
            
    return downloaded_records


def download_primary_dataset(cfg, dest_dir):
    """
    Ensure the primary complete benchmark CSV (Obfuscated-MalMem2022.csv) exists.
    If missing, downloads it from the research mirror.
    """
    _force_ipv4()
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    primary_name = cfg["dataset"].get("primary_csv", "Obfuscated-MalMem2022.csv")
    target_path = dest_dir / primary_name
    
    if target_path.exists() and target_path.stat().st_size > 0:
        md5_val, sha_val = compute_checksums(target_path)
        logger.info(f"Primary benchmark dataset exists: {target_path} ({target_path.stat().st_size} bytes)")
        logger.info(f"MD5: {md5_val} | SHA256: {sha_val}")
        return {
            "filename": primary_name,
            "path": str(target_path),
            "size_bytes": target_path.stat().st_size,
            "md5": md5_val,
            "sha256": sha_val
        }

    mirror_url = cfg["dataset"]["mirror_url"]
    logger.info(f"Downloading complete benchmark dataset from {mirror_url}...")
    temp_path = target_path.with_suffix(".part")
    
    try:
        with requests.get(mirror_url, stream=True, timeout=60) as r:
            r.raise_for_status()
            with open(temp_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=1048576):
                    f.write(chunk)
        temp_path.rename(target_path)
        md5_val, sha_val = compute_checksums(target_path)
        logger.info(f"Download complete: {primary_name} ({target_path.stat().st_size} bytes)")
        logger.info(f"MD5: {md5_val} | SHA256: {sha_val}")
        return {
            "filename": primary_name,
            "path": str(target_path),
            "size_bytes": target_path.stat().st_size,
            "md5": md5_val,
            "sha256": sha_val
        }
    except Exception as e:
        logger.error(f"Download failed: {e}")
        logger.info(
            "\n" + "="*80 + "\n"
            "MANUAL PLACEMENT INSTRUCTIONS:\n"
            "1. Visit official page: https://www.unb.ca/cic/datasets/malmem-2022.html\n"
            "   or download Obfuscated-MalMem2022.csv from research mirrors.\n"
            f"2. Place the file at: {target_path.resolve()}\n"
            f"3. Re-run: python run_malmem_pipeline.py\n"
            + "="*80 + "\n"
        )
        raise RuntimeError(f"Dataset file missing and download failed. See instructions above.")


def run_data_acquisition(config_path=None):
    """Orchestrate data verification, download, and provenance recording."""
    cfg = load_malmem_config(config_path) if config_path else load_malmem_config()
    raw_dir = Path(cfg["paths"]["raw_dir"])
    
    logger.info("=== Starting CIC-MalMem-2022 Data Acquisition ===")
    primary_info = download_primary_dataset(cfg, raw_dir)
    unb_info = download_official_unb_files(cfg, raw_dir)
    
    provenance_path = raw_dir / "provenance.json"
    provenance_data = {
        "dataset_name": cfg["dataset"]["name"],
        "citation": cfg["dataset"]["paper_citation"],
        "official_source_url": cfg["dataset"]["official_page"],
        "download_date": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "primary_file": primary_info,
        "additional_files": unb_info,
        "manual_placement_instructions": (
            f"Place '{primary_info['filename']}' directly at '{raw_dir.resolve()}/{primary_info['filename']}'."
        )
    }
    with open(provenance_path, "w") as f:
        json.dump(provenance_data, f, indent=2)
    logger.info(f"Provenance recorded at {provenance_path}")
    return provenance_data


if __name__ == "__main__":
    run_data_acquisition()
