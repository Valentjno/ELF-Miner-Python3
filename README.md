# ELF-Miner

Feature mining from ELF binary headers: extract header-derived features from a corpus of ELF files, select the discriminative ones, and produce the ready-to-classify datasets used by the experiments in `system/`.

> [!NOTE]
> Research code from the malware-analysis line of work. The `elfs/` corpus and the generated datasets under `results_feature_engineering/` and `system/` are inputs and outputs of the runs, not source.

## What is where

| Path | Contents |
|---|---|
| `ELFMiner.py`, `readelf3.py`, `elf-header/`, `elftools/` | ELF parsing and header feature extraction |
| `feature_selection/` | feature selection over the extracted headers |
| `keel/` | KEEL (WEKA) data files in ARFF format (`arff_headers/`) |
| `models/` | trained/evaluated models |
| `system/` | end-to-end pipeline: post-processing, final datasets (`final.csv`, `final.arff`), Java evaluation (`Makefile`, `evaluate.java`) |
| `elfs/` | the ELF sample corpus the miner reads |
| `docs/` | project site pages |

## Run

With the conda environment:

```bash
conda env create -f environment.yml   # env name: header_md_3.11
conda activate header_md_3.11
python3 run_system.py                  # mines every file in elfs/, builds system/final.csv, runs the system Makefile
```

Alternatively, the `Dockerfile` builds the same environment without conda.

`run_system.py` is the entry point: it runs `ELFMiner.py` on each sample in `elfs/`, timestamps the resulting `results.csv` into `results_feature_engineering/`, moves the current dataset to `system/final.csv`, and builds the evaluation in `system/`.
