# Source this inside WSL before running any Spark job.
# Reuses the PySpark distribution already installed for Windows Python (pure
# Python + JARs) with the Java 17 installed in WSL, so nothing is downloaded.
# Override WIN_SITE_PACKAGES if your Python lives elsewhere.
WIN_SITE_PACKAGES="${WIN_SITE_PACKAGES:-$(ls -d /mnt/c/Users/*/AppData/Local/Programs/Python/Python313/Lib/site-packages | head -n 1)}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}"
export SPARK_HOME="$WIN_SITE_PACKAGES/pyspark"
export PYTHONPATH="$SPARK_HOME/python/lib/pyspark.zip:$(ls "$SPARK_HOME"/python/lib/py4j-*.zip)"
export PYSPARK_PYTHON=python3
export PYSPARK_DRIVER_PYTHON=python3
