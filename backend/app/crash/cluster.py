"""栈哈希聚类引擎"""
from collections import defaultdict
from datetime import datetime


class CrashCluster:
    """崩溃聚类 Bucket"""

    def __init__(self, stack_hash: str):
        self.stack_hash = stack_hash
        self.crashes: list[dict] = []
        self.crash_count = 0
        self.first_seen = None
        self.last_seen = None
        self.representative_sample: dict | None = None
        self.is_classified = False
        self.llm_classification: str | None = None
        self.llm_score: float = 0.0

    def add_crash(self, crash: dict):
        """添加崩溃到 Bucket"""
        timestamp = crash.get("timestamp", datetime.utcnow().isoformat())
        if self.first_seen is None or timestamp < self.first_seen:
            self.first_seen = timestamp
        if self.last_seen is None or timestamp > self.last_seen:
            self.last_seen = timestamp

        self.crashes.append(crash)
        self.crash_count += 1

        # 保存第一个崩溃作为代表性样本
        if self.representative_sample is None:
            self.representative_sample = crash


class ClusterEngine:
    """高效崩溃聚类引擎

    算法：基于栈哈希的在线聚类
    - 时间复杂度: O(1) 每崩溃（哈希表查找）
    - 空间复杂度: O(unique_stacks)
    """

    def __init__(self, max_buckets: int = 10000):
        self.buckets: dict[str, CrashCluster] = {}
        self.max_buckets = max_buckets
        self.total_crashes = 0

    def ingest(self, crash: dict):
        """接收一个新崩溃，自动聚类"""
        stack_hash = crash.get("stack_hash", "")

        if not stack_hash:
            # 没有栈哈希的崩溃也给一个唯一 bucket
            stack_hash = f"unknown-{self.total_crashes}"

        if stack_hash not in self.buckets:
            # 限制 Bucket 数量防止内存溢出
            if len(self.buckets) >= self.max_buckets:
                oldest = min(
                    self.buckets.keys(),
                    key=lambda k: self.buckets[k].last_seen or "",
                )
                del self.buckets[oldest]

            self.buckets[stack_hash] = CrashCluster(stack_hash)

        self.buckets[stack_hash].add_crash(crash)
        self.total_crashes += 1

        return self.buckets[stack_hash]

    def get_top_buckets(self, n: int = 10, sort_by: str = "count") -> list[CrashCluster]:
        """获取 Top-N 高频崩溃 Bucket"""
        if sort_by == "count":
            sorted_buckets = sorted(
                self.buckets.values(),
                key=lambda b: b.crash_count,
                reverse=True,
            )
        elif sort_by == "recent":
            sorted_buckets = sorted(
                self.buckets.values(),
                key=lambda b: b.last_seen or "",
                reverse=True,
            )
        else:
            sorted_buckets = list(self.buckets.values())

        return sorted_buckets[:n]

    def get_unclassified_buckets(self) -> list[CrashCluster]:
        """获取所有未分类的 Bucket"""
        return [b for b in self.buckets.values() if not b.is_classified]

    def classify_bucket(self, stack_hash: str, classification: str, score: float = 0.0):
        """对 Bucket 进行 LLM 分类标记"""
        bucket = self.buckets.get(stack_hash)
        if bucket:
            bucket.is_classified = True
            bucket.llm_classification = classification
            bucket.llm_score = score

    def get_stats(self) -> dict:
        """获取聚类统计"""
        classified = sum(1 for b in self.buckets.values() if b.is_classified)
        return {
            "total_crashes": self.total_crashes,
            "unique_buckets": len(self.buckets),
            "classified_buckets": classified,
            "unclassified_buckets": len(self.buckets) - classified,
            "top_crash": self.get_top_buckets(1)[0].crash_count
            if self.buckets else 0,
        }

    def get_bucket_details(self, stack_hash: str) -> dict | None:
        """获取 Bucket 详情"""
        bucket = self.buckets.get(stack_hash)
        if not bucket:
            return None
        return {
            "stack_hash": bucket.stack_hash,
            "crash_count": bucket.crash_count,
            "first_seen": bucket.first_seen,
            "last_seen": bucket.last_seen,
            "classification": bucket.llm_classification,
            "sample": bucket.representative_sample,
        }


# 全局单例
cluster_engine = ClusterEngine()
