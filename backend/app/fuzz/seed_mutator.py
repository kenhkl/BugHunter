"""LLM 辅助种子模板生成"""
import json
from app.core.config import get_settings
from openai import OpenAI

settings = get_settings()


class SeedMutator:
    """基于 LLM 的结构化输入模板生成器

    注意：不是让 LLM 直接生成 fuzz 种子（不可行），
    而是让 LLM 分析协议/格式文档，生成结构化输入模板（JSON Schema），
    再由传统 fuzzer 在模板约束内进行变异。
    """

    def __init__(self):
        self.client = OpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None

    async def generate_input_template(
        self, syscall_name: str, syscall_desc: str, existing_seeds: list = None
    ) -> dict:
        """为指定系统调用生成结构化输入模板"""
        if not self.client:
            return {"template": {}, "syscall": syscall_name, "source": "fallback"}

        prompt = f"""You are a kernel fuzzing expert. Given the following Linux syscall description,
generate a structured JSON input template that describes valid argument shapes.

Syscall: {syscall_name}
Description: {syscall_desc}

The template should describe:
1. Each argument's type (int, pointer, buffer, fd, struct, etc.)
2. Valid value ranges
3. Relationships between arguments (e.g., buffer size must match length arg)

Output format:
{{
  "syscall": "{syscall_name}",
  "arguments": [
    {{"name": "...", "type": "...", "range": {{"min": ..., "max": ...}}, "depends_on": null}}
  ]
}}
"""
        response = self.client.chat.completions.create(
            model=settings.openai_model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.3,
            max_tokens=2000,
        )

        try:
            template = json.loads(response.choices[0].message.content)
            return template
        except json.JSONDecodeError:
            return {"template": {}, "syscall": syscall_name, "source": "parse_error"}

    def apply_template_to_seed(self, template: dict, count: int = 10) -> list[bytes]:
        """根据模板生成一组变异种子"""
        import random
        import struct

        seeds = []
        for _ in range(count):
            seed_parts = []
            for arg in template.get("arguments", []):
                arg_type = arg.get("type", "int")
                rng = arg.get("range", {})
                if arg_type == "int" or arg_type == "fd":
                    val = random.randint(rng.get("min", -1), rng.get("max", 4096))
                    seed_parts.append(struct.pack("<Q", val))
                elif arg_type == "buffer":
                    size = random.randint(rng.get("min", 0), min(rng.get("max", 4096), 256))
                    seed_parts.append(bytes([random.randint(0, 255) for _ in range(size)]))
                elif arg_type == "pointer":
                    seed_parts.append(struct.pack("<Q", 0))
                else:
                    seed_parts.append(struct.pack("<Q", 0))
            seeds.append(b"".join(seed_parts))
        return seeds


seed_mutator = SeedMutator()
