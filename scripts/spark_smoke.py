"""Smoke test: RDD -> DataFrame -> aggregation on local Spark."""
from pyspark.sql import SparkSession

spark = SparkSession.builder.master("local[4]").appName("smoke").getOrCreate()
rdd = spark.sparkContext.parallelize(range(1000), 4).map(lambda x: (x, x % 3))
rdd.toDF(["a", "b"]).groupBy("b").count().orderBy("b").show()
print("spark", spark.version)
spark.stop()
