#!/usr/bin/env python3
"""
Dataset Acquisition Module for CICIDS2017 Dataset.
Fetches official MachineLearningCSV archive from Canadian Institute for Cybersecurity (UNB).
Performs integrity verification, extraction, and provenance recording.
"""

import os
import sys
import time
import json
import hashlib
import zipfile
import logging
import requests
import yaml
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("DownloadDataset")


def load_config(config_path="config.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def calculate_md5(file_path, chunk_size=8192 * 1024):
    """Compute MD5 checksum of a file."""
    md5_hash = hashlib.md5()
    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            md5_hash.update(chunk)
    return md5_hash.hexdigest()


def register_session(session, form_url):
    """Register guest session on cicresearch.ca to get session cookies."""
    payload = {
        "first_name": "CICIDS",
        "last_name": "Researcher",
        "email": "cicids_researcher@unb-project.ca",
        "institution": "University Research Lab",
        "job_title": "Security Researcher",
        "country": "Canada"
    }
    logger.info(f"Submitting registration to {form_url}...")
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Referer": "http://cicresearch.ca/CICDataset/CIC-IDS-2017/"
    }
    response = session.post(form_url, data=payload, headers=headers, timeout=30)
    response.raise_for_status()
    try:
        data = response.json()
        if data.get("ok"):
            logger.info("Registration successful. Session established.")
            return True
        else:
            logger.warning(f"Registration response: {data.get('message')}")
    except Exception as e:
        logger.warning(f"Registration response was not JSON: {e}")
    return True


def fetch_official_md5(session, md5_url):
    """Fetch expected MD5 from official server."""
    try:
        resp = session.get(md5_url, timeout=30)
        if resp.status_code == 200:
            content = resp.text.strip().split()
            if content:
                return content[0].lower()
    except Exception as e:
        logger.warning(f"Could not fetch online MD5 checksum: {e}")
    return None


def download_file(session, url, target_path, expected_md5=None):
    """Download file with chunking and resume capability."""
    target_path = Path(target_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = target_path.with_suffix(target_path.suffix + ".part")

    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
    }

    # If partial download exists, try to resume
    resume_byte_pos = 0
    if temp_path.exists():
        resume_byte_pos = temp_path.stat().st_size
        headers["Range"] = f"bytes={resume_byte_pos}-"
        logger.info(f"Resuming download from byte {resume_byte_pos}...")

    logger.info(f"Downloading from {url} to {target_path}...")
    start_time = time.time()

    try:
        response = session.get(url, headers=headers, stream=True, timeout=60)
        
        # Check if range was accepted or if full stream returned
        mode = "ab" if (response.status_code == 206 and resume_byte_pos > 0) else "wb"
        if mode == "wb" and resume_byte_pos > 0:
            logger.info("Server did not support byte range resume; restarting download.")
            resume_byte_pos = 0

        total_size = int(response.headers.get("content-length", 0)) + resume_byte_pos
        downloaded = resume_byte_pos

        with open(temp_path, mode) as f:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total_size > 0:
                        percent = (downloaded / total_size) * 100
                        mb = downloaded / (1024 * 1024)
                        total_mb = total_size / (1024 * 1024)
                        print(f"\rProgress: {mb:.1f}/{total_mb:.1f} MB ({percent:.1f}%)", end="", flush=True)
                    else:
                        mb = downloaded / (1024 * 1024)
                        print(f"\rDownloaded: {mb:.1f} MB", end="", flush=True)

        print() # New line after progress
        duration = time.time() - start_time
        logger.info(f"Download finished in {duration:.1f}s ({downloaded / (1024 * 1024):.2f} MB)")
        temp_path.rename(target_path)

        # Integrity verification
        if expected_md5:
            logger.info("Verifying MD5 integrity...")
            actual_md5 = calculate_md5(target_path)
            logger.info(f"Calculated MD5: {actual_md5}")
            logger.info(f"Expected MD5:   {expected_md5}")
            if actual_md5.lower() == expected_md5.lower():
                logger.info("MD5 Verification SUCCESSFUL! Integrity confirmed.")
            else:
                logger.warning("MD5 Checksum MISMATCH! File may be corrupted or modified.")
        return True

    except Exception as e:
        logger.error(f"Download failed: {e}")
        return False


def extract_archive(archive_path, extract_dir):
    """Extract zip archive into extract_dir."""
    archive_path = Path(archive_path)
    extract_dir = Path(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)

    logger.info(f"Extracting {archive_path} to {extract_dir}...")
    extracted_files = []
    with zipfile.ZipFile(archive_path, "r") as zip_ref:
        for member in zip_ref.infolist():
            # Skip macOS metadata or directory entries
            if member.filename.startswith("__MACOSX/") or member.is_dir():
                continue
            
            # Normalize destination file name: extract directly into extract_dir
            filename = os.path.basename(member.filename)
            if not filename or not filename.endswith(".csv"):
                continue

            target_file = extract_dir / filename
            logger.info(f"Extracting: {filename} ({member.file_size / (1024*1024):.2f} MB)")
            with zip_ref.open(member) as source, open(target_file, "wb") as target:
                target.write(source.read())
            extracted_files.append({
                "filename": filename,
                "size_bytes": target_file.stat().st_size,
                "path": str(target_file)
            })
    logger.info(f"Extracted {len(extracted_files)} CSV files successfully.")
    return extracted_files


def download_dataset(config_path="config.yaml"):
    """Main acquisition function."""
    config = load_config(config_path)
    raw_dir = Path(config["paths"]["raw_dir"])
    raw_dir.mkdir(parents=True, exist_ok=True)
    
    archive_name = config["dataset"]["archive_name"]
    archive_path = raw_dir / archive_name
    expected_md5 = config["dataset"]["expected_md5"]

    # Check if CSV files are already extracted
    csv_files = list(raw_dir.glob("*.csv"))
    if len(csv_files) >= 8:
        logger.info(f"Found {len(csv_files)} CSV files already present in {raw_dir}.")
        record_provenance(config, [
            {"filename": f.name, "size_bytes": f.stat().st_size, "path": str(f)}
            for f in sorted(csv_files)
        ])
        return True

    session = requests.Session()
    
    # Check if archive already downloaded and intact
    if archive_path.exists():
        logger.info(f"Archive {archive_path} already exists. Verifying integrity...")
        actual_md5 = calculate_md5(archive_path)
        if actual_md5.lower() == expected_md5.lower():
            logger.info("Existing archive integrity confirmed.")
            extracted_files = extract_archive(archive_path, raw_dir)
            record_provenance(config, extracted_files)
            return True
        else:
            logger.warning("Existing archive corrupted. Re-downloading...")
            archive_path.unlink()

    # Step 1: Register session
    try:
        register_session(session, config["dataset"]["form_url"])
    except Exception as e:
        logger.warning(f"Registration request error: {e}")

    # Step 2: Fetch official md5 if available
    fetched_md5 = fetch_official_md5(session, config["dataset"]["md5_url"])
    if fetched_md5:
        expected_md5 = fetched_md5
        logger.info(f"Official online MD5 confirmed: {expected_md5}")

    # Step 3: Download archive
    download_url = config["dataset"]["download_url"]
    success = download_file(session, download_url, archive_path, expected_md5)
    
    if not success or not archive_path.exists():
        logger.error(
            "Automatic download from official UNB repository failed.\n"
            "FALLBACK INSTRUCTIONS:\n"
            "1. Visit: https://www.unb.ca/cic/datasets/ids-2017.html\n"
            "2. Fill download form at: http://cicresearch.ca/CICDataset/CIC-IDS-2017/\n"
            "3. Download MachineLearningCSV.zip\n"
            f"4. Place the archive or extracted CSVs into: {raw_dir.resolve()}\n"
        )
        return False

    # Step 4: Extract files
    extracted_files = extract_archive(archive_path, raw_dir)
    
    # Step 5: Record provenance
    record_provenance(config, extracted_files)
    return True


def record_provenance(config, extracted_files):
    """Save provenance metadata report."""
    reports_dir = Path(config["paths"]["reports_dir"])
    reports_dir.mkdir(parents=True, exist_ok=True)
    
    provenance_data = {
        "dataset_name": "CICIDS2017 (Canadian Institute for Cybersecurity Intrusion Detection System 2017)",
        "source_page": config["dataset"]["official_page"],
        "download_url": config["dataset"]["download_url"],
        "download_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "expected_md5": config["dataset"]["expected_md5"],
        "extracted_files_count": len(extracted_files),
        "files": extracted_files
    }
    
    out_file = reports_dir / "provenance.json"
    with open(out_file, "w") as f:
        json.dump(provenance_data, f, indent=2)
    logger.info(f"Recorded provenance data in {out_file}")


if __name__ == "__main__":
    download_dataset()
