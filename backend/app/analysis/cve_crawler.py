"""CVE/Exploit-DB 数据爬取与向量化 (Phase 2)

从 NVD (National Vulnerability Database) 和 Exploit-DB 获取 CVE 详情，
构建语义知识库用于 RAG 检索。
"""
import json
import time
import hashlib
import os
from datetime import datetime, timedelta
from typing import Optional
from dataclasses import dataclass, field
from app.core.config import get_settings

settings = get_settings()


@dataclass
class CVERecord:
    """CVE 记录"""
    cve_id: str
    title: str
    description: str
    severity: str = ""
    cvss_v3_score: float = 0.0
    cvss_v3_vector: str = ""
    affected_products: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published_date: str = ""
    last_modified: str = ""
    exploit_available: bool = False
    patch_available: bool = False
    source: str = "nvd"


class NVDClient:
    """NVD API 客户端

    API 文档: https://nvd.nist.gov/developers/vulnerabilities
    免费 API，无需密钥但有速率限制 (5 req/30s without key)
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, api_key: str = ""):
        self.api_key = api_key or getattr(settings, "nvd_api_key", "")
        self.session = None

    def _get_session(self):
        if self.session is None:
            import httpx
            self.session = httpx.Client(timeout=30, follow_redirects=True)
        return self.session

    def _make_request(self, params: dict) -> Optional[dict]:
        """发起 NVD API 请求"""
        session = self._get_session()
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        try:
            response = session.get(self.BASE_URL, params=params, headers=headers)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 403:
                time.sleep(30)  # 速率限制，等待重试
                response = session.get(self.BASE_URL, params=params, headers=headers)
                if response.status_code == 200:
                    return response.json()
            return None
        except Exception:
            return None

    def fetch_cves_by_keyword(self, keyword: str, max_results: int = 100) -> list[CVERecord]:
        """按关键词搜索 CVE"""
        results = []
        start_index = 0
        per_page = min(max_results, 100)

        while len(results) < max_results:
            params = {
                "keywordSearch": keyword,
                "resultsPerPage": per_page,
                "startIndex": start_index,
            }

            data = self._make_request(params)
            if not data or "vulnerabilities" not in data:
                break

            for item in data["vulnerabilities"]:
                record = self._parse_cve_item(item)
                if record:
                    results.append(record)

            total = data.get("totalResults", 0)
            start_index += per_page
            if start_index >= total:
                break

            # 速率限制
            time.sleep(6 if not self.api_key else 1)

        return results[:max_results]

    def fetch_cves_by_date(self, start_date: str, end_date: str = None,
                           max_results: int = 500) -> list[CVERecord]:
        """按日期范围获取 CVE"""
        if not end_date:
            end_date = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000")

        results = []
        start_index = 0
        per_page = 100

        while len(results) < max_results:
            params = {
                "pubStartDate": start_date,
                "pubEndDate": end_date,
                "resultsPerPage": per_page,
                "startIndex": start_index,
            }

            data = self._make_request(params)
            if not data or "vulnerabilities" not in data:
                break

            for item in data["vulnerabilities"]:
                record = self._parse_cve_item(item)
                if record:
                    results.append(record)

            total = data.get("totalResults", 0)
            start_index += per_page
            if start_index >= total:
                break

            time.sleep(6 if not self.api_key else 1)

        return results[:max_results]

    def fetch_kernel_cves(self, year: int = None, max_results: int = 200) -> list[CVERecord]:
        """获取 Linux 内核相关 CVE"""
        keywords = [
            "linux kernel",
            "linux kernel vulnerability",
            "CVE linux kernel use-after-free",
            "CVE linux kernel out-of-bounds",
            "CVE linux kernel race condition",
            "CVE linux kernel null pointer",
        ]

        all_records = []
        for kw in keywords:
            records = self.fetch_cves_by_keyword(kw, max_results=50)
            all_records.extend(records)
            if len(all_records) >= max_results:
                break

        # 去重
        seen = set()
        unique = []
        for r in all_records:
            if r.cve_id not in seen:
                seen.add(r.cve_id)
                unique.append(r)

        return unique[:max_results]

    def _parse_cve_item(self, item: dict) -> Optional[CVERecord]:
        """解析单个 CVE 条目"""
        try:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")

            # 描述
            descriptions = cve.get("descriptions", [])
            desc_en = ""
            for d in descriptions:
                if d.get("lang") == "en":
                    desc_en = d.get("value", "")
                    break

            # CVSS 分数
            cvss_score = 0.0
            cvss_vector = ""
            severity = ""
            metrics = cve.get("metrics", {})

            # 优先 CVSS v3
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
            if cvss_v3:
                cvss_data = cvss_v3[0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore", 0.0)
                cvss_vector = cvss_data.get("vectorString", "")
                severity = cvss_data.get("baseSeverity", "")

            # CWE
            cwe_ids = []
            weaknesses = cve.get("weaknesses", [])
            for w in weaknesses:
                for desc in w.get("description", []):
                    if desc.get("value", "").startswith("CWE-"):
                        cwe_ids.append(desc["value"])

            # 参考链接
            references = []
            for ref in cve.get("references", [])[:5]:
                url = ref.get("url", "")
                if url:
                    references.append(url)

            # 受影响产品
            products = []
            configurations = cve.get("configurations", [])
            for config in configurations:
                for node in config.get("nodes", []):
                    for cpe in node.get("cpeMatch", []):
                        criteria = cpe.get("criteria", "")
                        if "linux:linux_kernel" in criteria:
                            products.append("Linux Kernel")
                        elif criteria:
                            parts = criteria.split(":")
                            if len(parts) >= 4:
                                products.append(f"{parts[2]}:{parts[3]}")

            return CVERecord(
                cve_id=cve_id,
                title=f"{cve_id}: {desc_en[:100]}",
                description=desc_en,
                severity=severity,
                cvss_v3_score=cvss_score,
                cvss_v3_vector=cvss_vector,
                affected_products=list(set(products)),
                cwe_ids=cwe_ids,
                references=references,
                published_date=cve.get("published", ""),
                last_modified=cve.get("lastModified", ""),
                source="nvd",
            )
        except Exception:
            return None


class ExploitDBClient:
    """Exploit-DB 客户端

    使用 Exploit-DB 的 searchsploit 工具或 CSV 数据库。
    """

    CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    LOCAL_DB_PATH = "/tmp/exploitdb_exploits.csv"

    def __init__(self):
        self._db_cache: list[dict] = []

    def download_database(self) -> bool:
        """下载 Exploit-DB CSV 数据库"""
        try:
            import httpx
            response = httpx.get(self.CSV_URL, timeout=60, follow_redirects=True)
            if response.status_code == 200:
                with open(self.LOCAL_DB_PATH, "wb") as f:
                    f.write(response.content)
                return True
            return False
        except Exception:
            return False

    def search_by_cve(self, cve_id: str) -> list[dict]:
        """搜索 CVE 对应的 exploit"""
        exploits = []
        try:
            import httpx
            url = f"https://www.exploit-db.com/search?cve={cve_id.replace('CVE-', '')}"
            # Exploit-DB 搜索通常需要浏览器，这里用 CSV 降级
        except Exception:
            pass

        # 从本地 CSV 搜索
        if os.path.isfile(self.LOCAL_DB_PATH):
            exploits = self._search_csv(cve_id)

        return exploits

    def _search_csv(self, keyword: str) -> list[dict]:
        """从 CSV 搜索"""
        results = []
        try:
            with open(self.LOCAL_DB_PATH, "r", errors="ignore") as f:
                header = f.readline()  # 跳过表头
                for line in f:
                    parts = line.strip().split(",", 4)
                    if len(parts) >= 4:
                        edb_id, file_name, description, date = parts[0], parts[1], parts[2], parts[3]
                        if keyword.lower() in description.lower() or keyword.lower() in file_name.lower():
                            results.append({
                                "edb_id": edb_id,
                                "file_name": file_name,
                                "description": description,
                                "date": date,
                            })
                        if len(results) >= 20:
                            break
        except Exception:
            pass
        return results

    def get_recent_kernel_exploits(self, limit: int = 50) -> list[dict]:
        """获取最近的内核 exploit"""
        if not os.path.isfile(self.LOCAL_DB_PATH):
            self.download_database()

        results = []
        kernel_keywords = ["kernel", "linux", "uaf", "use-after-free", "overflow", "privilege"]
        try:
            with open(self.LOCAL_DB_PATH, "r", errors="ignore") as f:
                f.readline()  # 跳过表头
                for line in f:
                    parts = line.strip().split(",", 4)
                    if len(parts) >= 4:
                        desc = parts[2].lower()
                        if any(kw in desc for kw in kernel_keywords):
                            results.append({
                                "edb_id": parts[0],
                                "file_name": parts[1],
                                "description": parts[2],
                                "date": parts[3],
                            })
                        if len(results) >= limit:
                            break
        except Exception:
            pass
        return results


class CVEDataPipeline:
    """CVE 数据采集与向量化管线

    完整流程:
    1. 从 NVD 批量拉取 CVE 数据
    2. 从 Exploit-DB 关联 exploit 信息
    3. 转换为 CVEDocument 格式
    4. 送入 RAG 向量化存储
    """

    def __init__(self):
        self.nvd = NVDClient()
        self.exploitdb = ExploitDBClient()

    def collect_kernel_cves(self, max_results: int = 500) -> list[CVERecord]:
        """采集内核相关 CVE"""
        return self.nvd.fetch_kernel_cves(max_results=max_results)

    def collect_recent_cves(self, days: int = 90, max_results: int = 200) -> list[CVERecord]:
        """采集最近 N 天的 CVE"""
        start = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%dT00:00:00.000")
        return self.nvd.fetch_cves_by_date(start, max_results=max_results)

    def enrich_with_exploits(self, records: list[CVERecord]) -> list[CVERecord]:
        """用 Exploit-DB 信息丰富 CVE 记录"""
        for record in records:
            exploits = self.exploitdb.search_by_cve(record.cve_id)
            if exploits:
                record.exploit_available = True
                for exp in exploits[:2]:
                    record.references.append(
                        f"https://www.exploit-db.com/exploits/{exp['edb_id']}"
                    )
        return records

    def convert_to_documents(self, records: list[CVERecord]) -> list:
        """转换为 RAG 可用的 CVEDocument"""
        from app.analysis.rag import CVEDocument

        documents = []
        for r in records:
            doc = CVEDocument(
                cve_id=r.cve_id,
                title=r.title,
                description=r.description,
                severity=r.severity,
                cvss_score=r.cvss_v3_score,
                affected_products=r.affected_products,
                cwe_ids=r.cwe_ids,
                references=r.references,
                exploit_available=r.exploit_available,
                published_date=r.published_date,
            )
            documents.append(doc)
        return documents

    def run_full_pipeline(self, max_cves: int = 500) -> dict:
        """运行完整的数据采集与向量化管线"""
        start_time = time.time()

        # 1. 采集 CVE
        records = self.collect_kernel_cves(max_results=max_cves)

        # 2. 丰富 exploit 信息
        records = self.enrich_with_exploits(records)

        # 3. 转换格式
        documents = self.convert_to_documents(records)

        # 4. 存入 RAG
        from app.analysis.rag import rag_retriever
        insert_result = rag_retriever.insert_documents(documents)

        elapsed = time.time() - start_time

        return {
            "success": True,
            "cves_collected": len(records),
            "documents_inserted": insert_result.get("inserted", 0),
            "backend": insert_result.get("backend", "unknown"),
            "exploit_linked": sum(1 for r in records if r.exploit_available),
            "elapsed_seconds": round(elapsed, 2),
        }


# 全局单例
cve_pipeline = CVEDataPipeline()
