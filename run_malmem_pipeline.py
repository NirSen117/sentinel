#!/usr/bin/env python3
"""
CLI Runner for CIC-MalMem-2022 Preprocessing and Baseline Training Pipeline.
Executes data acquisition verification, dataset inspection, reproducible preprocessing,
and baseline modeling.
"""

import sys
import argparse
import logging

from src.cic_malmem_2022.config import load_malmem_config
from src.cic_malmem_2022.download import run_data_acquisition
from src.cic_malmem_2022.inspect_dataset import inspect_cic_malmem
from src.cic_malmem_2022.pipeline import run_preprocessing_pipeline
from src.cic_malmem_2022.baseline_models import train_and_evaluate_baselines

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("CICMalMem2022.Runner")


def main():
    parser = argparse.ArgumentParser(
        description="Run CIC-MalMem-2022 Preprocessing and Baseline-Training Workflow"
    )
    parser.add_argument("--config", type=str, default="config_malmem.yaml", help="Path to config file")
    parser.add_argument("--download", action="store_true", help="Run data acquisition check and provenance")
    parser.add_argument("--inspect", action="store_true", help="Run data inspection and schema validation")
    parser.add_argument("--preprocess", action="store_true", help="Run reproducible preprocessing pipeline")
    parser.add_argument("--train", action="store_true", help="Train and evaluate baseline models")
    parser.add_argument("--all", action="store_true", help="Execute complete end-to-end workflow")

    args = parser.parse_args()

    # If no flags provided, default to --all
    if not (args.download or args.inspect or args.preprocess or args.train or args.all):
        args.all = True

    logger.info("Initializing CIC-MalMem-2022 Workflow...")
    cfg = load_malmem_config(args.config)

    if args.download or args.all:
        logger.info("\n>>> STAGE 1: Data Acquisition & Provenance Verification")
        run_data_acquisition(args.config)

    if args.inspect or args.all:
        logger.info("\n>>> STAGE 2: Dataset Inspection & Schema Audit")
        inspect_cic_malmem(args.config)

    if args.preprocess or args.all:
        logger.info("\n>>> STAGE 3: Preprocessing & Group-Aware Partitioning")
        run_preprocessing_pipeline(args.config)

    if args.train or args.all:
        logger.info("\n>>> STAGE 4: Baseline Model Training & Evaluation")
        train_and_evaluate_baselines(args.config)

    logger.info("\n=== Workflow Completed Successfully! ===")


if __name__ == "__main__":
    main()
