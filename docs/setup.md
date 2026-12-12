# Setup and execution

Tested on Windows 11 (Intel Core Ultra 7 255H, 16 threads, 23 GB) with
Python 3.13, Node 26, and WSL 2 Ubuntu with Java 17 and Python 3.14.

All commands are run from the project root.

## Install (once)

```powershell
pip install -r requirements.txt
```

```powershell
npm install
```

Dataset (already in `data/raw/` here): download `No-SQL_Gen-v1.0.zip` from
<https://doi.org/10.5281/zenodo.8256115> into `data/raw/zenodo_8256115/` and
extract `finaldataset.json` next to it.

Spark in WSL reuses the PySpark package of Windows Python (`scripts/spark_env.sh`).
It needs a Linux build of numpy, kept inside the project:

```powershell
python -m pip download numpy --only-binary=:all: --platform manylinux_2_28_x86_64 --python-version 3.14 -d tools/wheels
```

```powershell
python -c "import zipfile,glob; zipfile.ZipFile(glob.glob('tools/wheels/numpy-*.whl')[0]).extractall('tools/wsl-pylib')"
```

Optional MongoDB 8.0.4 for WSL (the app uses an in-memory mock without it):
download `mongodb-linux-x86_64-ubuntu2404-8.0.4.tgz` from fastdl.mongodb.org,
check its `.sha256`, then inside WSL:

```bash
mkdir -p ~/.bd44/mongodb && tar -xzf tools/mongodb/mongodb-linux-x86_64-ubuntu2404-8.0.4.tgz -C ~/.bd44/mongodb --strip-components=1
```

## Reproduce the results

Experiments 1–7 and 10, and the deployed models (about 3 minutes):

```powershell
python -m src.evaluation.experiments
```

Experiment 8, middleware latency (add `$env:MONGO_URL` / `$env:DETECTOR_WORKERS=4` for the other variants):

```powershell
node scripts/latency_benchmark.js
```

Experiment 9, Spark:

```powershell
wsl -d Ubuntu -e bash scripts/run_bigdata.sh
```

Figures and notebooks:

```powershell
python -m src.evaluation.plots
```

```powershell
python scripts/build_notebooks.py
```

## Tests

```powershell
python -m pytest -q
```

```powershell
node --test tests/node/app.test.js
```

## Run the demo

Optional database, in its own terminal:

```powershell
wsl -d Ubuntu -e bash scripts/start_mongo.sh
```

```powershell
$env:MONGO_URL = "mongodb://127.0.0.1:27117"
```

```powershell
npm start
```

Open <http://127.0.0.1:3044>.
