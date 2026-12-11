#!/usr/bin/env python3
"""
Main Execution and Orchestration Pipeline for CICIDS2017 Analysis.

Supported CLI Commands:
  python main.py --download     # Fetch dataset from official UNB repository and verify integrity
  python main.py --inspect      # Perform exploratory dataset inspection and produce audit reports
  python main.py --preprocess   # Run reproducible cleaning, deduplication, and label normalization
  python main.py --feature-eng  # Run leak-free train/test splitting, fitting scalers & mutual info
  python main.py --visualize    # Generate 13+ high-resolution 300 DPI publication charts
  python main.py --train        # Train and evaluate 6 ML baselines (Binary + Multiclass)
  python main.py --all          # Execute complete pipeline end-to-end
"""

import sys
import os
import argparse
import logging
import time
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.download_dataset import download_dataset
from src.inspect_dataset import inspect_dataset
from src.preprocess import preprocess_dataset
from src.feature_engineering import run_feature_engineering
from src.visualization import generate_all_visualizations
from src.model_training import run_all_training

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [MainPipeline]: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("logs/pipeline.log", mode="a")
    ]
)
logger = logging.getLogger("MainPipeline")


def parse_args():
    parser = argparse.ArgumentParser(
        description="CICIDS2017 Intrusion Detection Dataset Automated Pipeline"
    )
    parser.add_argument("--download", action="store_true", help="Download raw dataset and verify integrity")
    parser.add_argument("--inspect", action="store_true", help="Perform comprehensive dataset inspection")
    parser.add_argument("--preprocess", action="store_true", help="Run preprocessing, deduplication, and encoding")
    parser.add_argument("--feature-eng", action="store_true", help="Run stratified splitting, scalers, and mutual info")
    parser.add_argument("--visualize", action="store_true", help="Generate all 300 DPI visualizations")
    parser.add_argument("--train", action="store_true", help="Train and benchmark 6 ML baseline models")
    parser.add_argument("--all", action="store_true", help="Execute complete pipeline end-to-end")
    parser.add_argument("--config", type=str, default="config.yaml", help="Path to config.yaml file")
    return parser.parse_args()


def main():
    args = parse_args()
    config_path = args.config
    os.makedirs("logs", exist_ok=True)

    # If no flags passed, display help
    if not any([args.download, args.inspect, args.preprocess, args.feature_eng, args.visualize, args.train, args.all]):
        logger.info("No execution flag provided. Running --all by default.")
        args.all = True

    overall_start = time.time()
    logger.info("=" * 70)
    logger.info("CICIDS2017 INTRUSION DETECTION PIPELINE EXECUTION STARTED")
    logger.info("=" * 70)

    try:
        # Stage 1: Acquisition
        if args.download or args.all:
            logger.info(">>> STAGE 1: Dataset Acquisition")
            download_dataset(config_path)

        # Stage 2: Inspection
        if args.inspect or args.all:
            logger.info(">>> STAGE 2: Dataset Inspection & Schema Auditing")
            inspect_dataset(config_path)

        # Stage 3: Preprocessing
        if args.preprocess or args.all:
            logger.info(">>> STAGE 3: Data Cleaning & Preprocessing")
            preprocess_dataset(config_path)

        # Stage 4: Feature Engineering & Scaling
        if args.feature_eng or args.all:
            logger.info(">>> STAGE 4: Feature Engineering & Leak-Free Scaling")
            run_feature_engineering(config_path)

        # Stage 5: Visualization
        if args.visualize or args.all:
            logger.info(">>> STAGE 5: Exploratory Data Analysis & Visualization")
            generate_all_visualizations(config_path)

        # Stage 6: Model Training & Evaluation
        if args.train or args.all:
            logger.info(">>> STAGE 6: Baseline Machine Learning Training & Evaluation")
            run_all_training(config_path)

        total_elapsed = time.time() - overall_start
        logger.info("=" * 70)
        logger.info(f"CICIDS2017 PIPELINE COMPLETED SUCCESSFULLY IN {total_elapsed:.2f}s")
        logger.info("=" * 70)

    except Exception as e:
        logger.exception(f"Pipeline execution encountered an error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
