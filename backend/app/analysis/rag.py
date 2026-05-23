"""RAG 检索模块 (Phase 2)

基于 Milvus 向量数据库的 CVE/漏洞知识库语义检索。
用于在 LLM 分析时提供历史漏洞上下文，提升分析准确率。
"""
import json
import hashlib
import time
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class CVEDocument:
    """CVE 文档结构"""
    cve_id: str
    title: str
    description: str
    severity: str = ""          # CRITICAL/HIGH/MEDIUM/LOW
    cvss_score: float = 0.0
    affected_products: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    exploit_available: bool = False
    patch_available: bool = False
    published_date: str = ""
    vector: list[float] = field(default_factory=list)

    def to_text(self) -> str:
        """转换为可嵌入的文本"""
        parts = [
            f"CVE: {self.cve_id}",
            f"Title: {self.title}",
            f"Description: {self.description}",
        ]
        if self.severity:
            parts.append(f"Severity: {self.severity}")
        if self.cwe_ids:
            parts.append(f"CWE: {', '.join(self.cwe_ids)}")
        if self.affected_products:
            parts.append(f"Affected: {', '.join(self.affected_products[:3])}")
        return "\n".join(parts)


class EmbeddingProvider:
    """向量嵌入提供者（支持 OpenAI 和本地模型）"""

    def __init__(self):
        self._client = None
        self._model = None

    def _get_client(self):
        if self._client is None:
            if settings.openai_api_key:
                from openai import OpenAI
                self._client = OpenAI(api_key=settings.openai_api_key)
                self._model = "text-embedding-3-small"
            else:
                self._client = "local"
        return self._client

    def embed(self, text: str) -> list[float]:
        """生成文本的向量嵌入"""
        client = self._get_client()

        if client == "local":
            return self._local_embed(text)

        try:
            response = client.embeddings.create(
                model=self._model,
                input=text,
            )
            return response.data[0].embedding
        except Exception:
            return self._local_embed(text)

    def embed_batch(self, texts: list[str], batch_size: int = 100) -> list[list[float]]:
        """批量生成向量嵌入"""
        client = self._get_client()

        if client == "local":
            return [self._local_embed(t) for t in texts]

        all_embeddings = []
        for i in range(0, len(texts), batch_size):
            batch = texts[i:i + batch_size]
            try:
                response = client.embeddings.create(
                    model=self._model,
                    input=batch,
                )
                all_embeddings.extend([d.embedding for d in response.data])
            except Exception:
                for t in batch:
                    all_embeddings.append(self._local_embed(t))

        return all_embeddings

    def _local_embed(self, text: str) -> list[float]:
        """本地简易嵌入（降级方案，基于哈希的伪向量）"""
        # 生成 384 维伪向量（用于无 API 时的基本功能）
        hash_val = hashlib.sha512(text.encode()).hexdigest()
        vector = []
        for i in range(0, min(len(hash_val), 768), 2):
            val = int(hash_val[i:i+2], 16) / 255.0 * 2 - 1  # 归一化到 [-1, 1]
            vector.append(val)
        # 填充到 384 维
        while len(vector) < 384:
            vector.append(0.0)
        return vector[:384]


class RAGRetriever:
    """RAG 语义检索引擎

    核心职责:
    1. 管理 Milvus 集合（CVE 知识库）
    2. 向量化并存储 CVE 文档
    3. 语义检索相似漏洞
    4. 提供 LLM 可消费的上下文
    """

    COLLECTION_NAME = "cve_knowledge"
    DIMENSION = 384  # text-embedding-3-small 输出维度（降级后）

    def __init__(self):
        self.embedding = EmbeddingProvider()
        self._milvus_client = None
        self._collection = None
        self._in_memory_store: list[dict] = []  # 内存降级存储

    def _get_milvus(self):
        """获取 Milvus 连接（延迟初始化）"""
        if self._milvus_client is not None:
            return self._milvus_client

        try:
            from pymilvus import MilvusClient
            milvus_uri = getattr(settings, "milvus_uri", "http://localhost:19530")
            self._milvus_client = MilvusClient(uri=milvus_uri)
            return self._milvus_client
        except ImportError:
            return None
        except Exception:
            return None

    def create_collection(self) -> bool:
        """创建 Milvus 集合"""
        client = self._get_milvus()
        if not client:
            return False

        try:
            from pymilvus import CollectionSchema, FieldSchema, DataType

            fields = [
                FieldSchema(name="id", dtype=DataType.VARCHAR, is_primary=True, max_length=64),
                FieldSchema(name="cve_id", dtype=DataType.VARCHAR, max_length=32),
                FieldSchema(name="title", dtype=DataType.VARCHAR, max_length=512),
                FieldSchema(name="description", dtype=DataType.VARCHAR, max_length=4096),
                FieldSchema(name="severity", dtype=DataType.VARCHAR, max_length=16),
                FieldSchema(name="cvss_score", dtype=DataType.FLOAT),
                FieldSchema(name="cwe_ids", dtype=DataType.VARCHAR, max_length=512),
                FieldSchema(name="vector", dtype=DataType.FLOAT_VECTOR, dim=self.DIMENSION),
            ]

            schema = CollectionSchema(fields, description="CVE knowledge base")
            client.create_collection(
                collection_name=self.COLLECTION_NAME,
                schema=schema,
            )

            # 创建向量索引
            index_params = client.prepare_index_params()
            index_params.add_index(
                field_name="vector",
                index_type="IVF_FLAT",
                metric_type="COSINE",
                params={"nlist": 128},
            )
            client.create_index(self.COLLECTION_NAME, index_params)

            return True
        except Exception:
            return False

    def insert_documents(self, documents: list[CVEDocument]) -> dict:
        """插入 CVE 文档到知识库"""
        if not documents:
            return {"inserted": 0}

        # 生成向量
        texts = [doc.to_text() for doc in documents]
        vectors = self.embedding.embed_batch(texts)

        for doc, vec in zip(documents, vectors):
            doc.vector = vec

        # 尝试 Milvus
        client = self._get_milvus()
        if client:
            return self._insert_milvus(client, documents)
        else:
            return self._insert_memory(documents)

    def _insert_milvus(self, client, documents: list[CVEDocument]) -> dict:
        """插入到 Milvus"""
        try:
            data = []
            for doc in documents:
                data.append({
                    "id": hashlib.sha256(doc.cve_id.encode()).hexdigest()[:64],
                    "cve_id": doc.cve_id,
                    "title": doc.title[:512],
                    "description": doc.description[:4096],
                    "severity": doc.severity,
                    "cvss_score": doc.cvss_score,
                    "cwe_ids": ",".join(doc.cwe_ids),
                    "vector": doc.vector,
                })

            client.insert(self.COLLECTION_NAME, data)
            return {"inserted": len(data), "backend": "milvus"}
        except Exception as e:
            # 降级到内存
            return self._insert_memory(documents)

    def _insert_memory(self, documents: list[CVEDocument]) -> dict:
        """插入到内存存储（降级方案）"""
        for doc in documents:
            self._in_memory_store.append({
                "cve_id": doc.cve_id,
                "title": doc.title,
                "description": doc.description,
                "severity": doc.severity,
                "cvss_score": doc.cvss_score,
                "cwe_ids": doc.cwe_ids,
                "vector": doc.vector,
            })
        return {"inserted": len(documents), "backend": "memory"}

    def search(self, query: str, top_k: int = 5, filters: dict = None) -> list[dict]:
        """语义检索相似 CVE"""
        query_vector = self.embedding.embed(query)

        client = self._get_milvus()
        if client:
            return self._search_milvus(client, query_vector, top_k, filters)
        else:
            return self._search_memory(query_vector, top_k, filters)

    def _search_milvus(self, client, query_vector: list[float],
                       top_k: int, filters: dict = None) -> list[dict]:
        """从 Milvus 检索"""
        try:
            search_params = {"metric_type": "COSINE", "params": {"nprobe": 16}}
            filter_expr = None
            if filters:
                if filters.get("severity"):
                    filter_expr = f'severity == "{filters["severity"]}"'
                if filters.get("min_cvss"):
                    prefix = f"{filter_expr} && " if filter_expr else ""
                    filter_expr = f'{prefix}cvss_score >= {filters["min_cvss"]}'

            results = client.search(
                collection_name=self.COLLECTION_NAME,
                data=[query_vector],
                limit=top_k,
                output_fields=["cve_id", "title", "description", "severity", "cvss_score", "cwe_ids"],
                search_params=search_params,
                filter=filter_expr,
            )

            hits = []
            for hit in results[0]:
                entity = hit.get("entity", {})
                hits.append({
                    "cve_id": entity.get("cve_id", ""),
                    "title": entity.get("title", ""),
                    "description": entity.get("description", ""),
                    "severity": entity.get("severity", ""),
                    "cvss_score": entity.get("cvss_score", 0),
                    "cwe_ids": entity.get("cwe_ids", "").split(",") if entity.get("cwe_ids") else [],
                    "score": hit.get("distance", 0),
                })
            return hits
        except Exception:
            return self._search_memory(query_vector, top_k, filters)

    def _search_memory(self, query_vector: list[float],
                       top_k: int, filters: dict = None) -> list[dict]:
        """从内存存储检索（降级方案，使用余弦相似度）"""
        if not self._in_memory_store:
            return []

        scored = []
        for doc in self._in_memory_store:
            if not doc["vector"]:
                continue

            # 应用过滤器
            if filters:
                if filters.get("severity") and doc.get("severity") != filters["severity"]:
                    continue
                if filters.get("min_cvss") and doc.get("cvss_score", 0) < filters["min_cvss"]:
                    continue

            score = self._cosine_similarity(query_vector, doc["vector"])
            scored.append({**doc, "score": score})

        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]

    @staticmethod
    def _cosine_similarity(a: list[float], b: list[float]) -> float:
        """计算余弦相似度"""
        if len(a) != len(b):
            min_len = min(len(a), len(b))
            a, b = a[:min_len], b[:min_len]

        dot_product = sum(x * y for x, y in zip(a, b))
        norm_a = sum(x * x for x in a) ** 0.5
        norm_b = sum(x * x for x in b) ** 0.5

        if norm_a == 0 or norm_b == 0:
            return 0.0
        return dot_product / (norm_a * norm_b)

    def get_context_for_crash(self, crash: dict, top_k: int = 3) -> str:
        """为崩溃生成 RAG 上下文（供 LLM 使用）"""
        # 构建查询
        crash_type = crash.get("crash_type", "")
        stack = crash.get("stack_trace", [])
        symbols = [f.get("symbol", "") for f in stack[:5] if f.get("symbol")]
        subsystem = stack[0].get("module", "") if stack else ""

        query_parts = [crash_type]
        if symbols:
            query_parts.extend(symbols)
        if subsystem:
            query_parts.append(subsystem)

        query = " ".join(query_parts)

        # 检索相似 CVE
        hits = self.search(query, top_k=top_k)

        if not hits:
            return ""

        # 构建上下文
        context_parts = ["Similar historical vulnerabilities:"]
        for i, hit in enumerate(hits, 1):
            cve_id = hit.get("cve_id", "N/A")
            title = hit.get("title", "")
            desc = hit.get("description", "")[:200]
            score = hit.get("score", 0)
            context_parts.append(f"{i}. [{cve_id}] {title} (similarity: {score:.2f})")
            if desc:
                context_parts.append(f"   {desc}")

        return "\n".join(context_parts)

    def get_collection_stats(self) -> dict:
        """获取知识库统计"""
        client = self._get_milvus()
        if client:
            try:
                stats = client.get_collection_stats(self.COLLECTION_NAME)
                return {
                    "backend": "milvus",
                    "total_documents": int(stats.get("row_count", 0)),
                    "collection": self.COLLECTION_NAME,
                }
            except Exception:
                pass

        return {
            "backend": "memory",
            "total_documents": len(self._in_memory_store),
            "collection": self.COLLECTION_NAME,
        }


# 全局单例
rag_retriever = RAGRetriever()
