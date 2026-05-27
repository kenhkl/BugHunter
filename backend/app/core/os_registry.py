"""OS 注册表 - 统一管理操作系统目标配置

支持预置 OS 和自定义/未发布版本的注册。
根据 OS 类型自动选择 Fuzz 引擎。
"""
from dataclasses import dataclass, field


@dataclass
class OSPreset:
    """操作系统预置配置"""
    os_id: str              # e.g. "linux_6.1", "openeuler_24.03"
    display_name: str       # e.g. "Linux 6.1 LTS"
    family: str             # "linux" | "windows" | "darwin" | "other"
    arch: str = "amd64"     # "amd64" | "arm64"
    image_path: str = ""    # qcow2/vmdk/iso 路径
    kernel_path: str = ""   # 内核镜像路径 (Linux)
    cmdline: str = ""       # 内核启动参数
    image_format: str = "qcow2"  # "qcow2" | "vmdk" | "iso"
    default_engine: str = "syzkaller"  # "syzkaller" | "aflpp" | "dynamorio"
    syzkaller_target: str = ""  # e.g. "linux/amd64"
    notes: str = ""


# 预置 OS 配置
_OS_PRESETS: dict[str, OSPreset] = {
    "linux_5.15": OSPreset(
        os_id="linux_5.15", display_name="Linux 5.15 LTS",
        family="linux", default_engine="syzkaller",
        syzkaller_target="linux/amd64",
    ),
    "linux_6.1": OSPreset(
        os_id="linux_6.1", display_name="Linux 6.1 LTS",
        family="linux", default_engine="syzkaller",
        syzkaller_target="linux/amd64",
    ),
    "linux_6.6": OSPreset(
        os_id="linux_6.6", display_name="Linux 6.6 LTS",
        family="linux", default_engine="syzkaller",
        syzkaller_target="linux/amd64",
    ),
    "openeuler_22.03": OSPreset(
        os_id="openeuler_22.03", display_name="openEuler 22.03 LTS",
        family="linux", default_engine="syzkaller",
        syzkaller_target="linux/amd64",
    ),
    "openeuler_24.03": OSPreset(
        os_id="openeuler_24.03", display_name="openEuler 24.03 LTS",
        family="linux", default_engine="syzkaller",
        syzkaller_target="linux/amd64",
    ),
    "windows_10": OSPreset(
        os_id="windows_10", display_name="Windows 10",
        family="windows", default_engine="dynamorio",
        syzkaller_target="windows/amd64",
    ),
    "windows_11": OSPreset(
        os_id="windows_11", display_name="Windows 11",
        family="windows", default_engine="dynamorio",
        syzkaller_target="windows/amd64",
    ),
    "windows_server_2022": OSPreset(
        os_id="windows_server_2022", display_name="Windows Server 2022",
        family="windows", default_engine="dynamorio",
        syzkaller_target="windows/amd64",
    ),
    "macos_14": OSPreset(
        os_id="macos_14", display_name="macOS Sonoma (14)",
        family="darwin", default_engine="syzkaller",
        syzkaller_target="darwin/amd64",
    ),
    "macos_15": OSPreset(
        os_id="macos_15", display_name="macOS Sequoia (15)",
        family="darwin", default_engine="syzkaller",
        syzkaller_target="darwin/amd64",
    ),
}

# 运行时自定义 OS 注册表
_custom_os: dict[str, OSPreset] = {}

# 内核级 scope（使用 syzkaller）
KERNEL_SCOPES = {"kernel_driver", "network_stack", "file_system", "ipc"}


def resolve_family(os_id: str) -> str:
    """从 OS 标识推断系统家族"""
    os_lower = os_id.lower()
    if os_lower.startswith("linux") or os_lower.startswith("openeuler"):
        return "linux"
    if os_lower.startswith("windows") or os_lower.startswith("win"):
        return "windows"
    if os_lower.startswith("darwin") or os_lower.startswith("macos"):
        return "darwin"
    return "other"


def get_os_config(os_id: str) -> OSPreset:
    """获取 OS 配置，预置不存在时自动创建自定义条目"""
    if os_id in _OS_PRESETS:
        return _OS_PRESETS[os_id]
    if os_id in _custom_os:
        return _custom_os[os_id]

    # 自动推断配置
    family = resolve_family(os_id)
    syzkaller_targets = {
        "linux": "linux/amd64",
        "windows": "windows/amd64",
        "darwin": "darwin/amd64",
    }
    default_engines = {
        "linux": "syzkaller",
        "windows": "dynamorio",
        "darwin": "syzkaller",
        "other": "syzkaller",
    }
    preset = OSPreset(
        os_id=os_id,
        display_name=os_id,
        family=family,
        default_engine=default_engines.get(family, "syzkaller"),
        syzkaller_target=syzkaller_targets.get(family, "linux/amd64"),
    )
    _custom_os[os_id] = preset
    return preset


def select_engine(os_id: str, scope: str = "kernel_driver") -> str:
    """根据 OS 类型和扫描范围选择最佳 Fuzz 引擎

    规则：
    - 内核 scope (kernel_driver/network_stack/file_system/ipc) → syzkaller
    - Windows 用户态 (system_service) → dynamorio
    - Linux/macOS 用户态 (system_service) → aflpp
    """
    family = resolve_family(os_id)

    if scope in KERNEL_SCOPES:
        return "syzkaller"

    # 用户态
    if family == "windows":
        return "dynamorio"
    return "aflpp"


def register_custom_os(
    os_id: str,
    display_name: str = "",
    family: str = "",
    image_path: str = "",
    kernel_path: str = "",
    image_format: str = "qcow2",
    arch: str = "amd64",
) -> OSPreset:
    """注册自定义操作系统"""
    if not family:
        family = resolve_family(os_id)

    syzkaller_targets = {
        "linux": "linux/amd64",
        "windows": "windows/amd64",
        "darwin": "darwin/amd64",
    }
    default_engines = {
        "linux": "syzkaller",
        "windows": "dynamorio",
        "darwin": "syzkaller",
        "other": "syzkaller",
    }

    preset = OSPreset(
        os_id=os_id,
        display_name=display_name or os_id,
        family=family,
        arch=arch,
        image_path=image_path,
        kernel_path=kernel_path,
        image_format=image_format,
        default_engine=default_engines.get(family, "syzkaller"),
        syzkaller_target=syzkaller_targets.get(family, "linux/amd64"),
    )
    _custom_os[os_id] = preset
    return preset


def list_presets() -> list[OSPreset]:
    """列出所有预置 OS"""
    return list(_OS_PRESETS.values())


def list_all() -> list[OSPreset]:
    """列出所有 OS（预置 + 自定义）"""
    return list(_OS_PRESETS.values()) + list(_custom_os.values())


def update_image_path(os_id: str, image_path: str):
    """更新 OS 的镜像路径"""
    preset = get_os_config(os_id)
    preset.image_path = image_path
    # 确保在注册表中
    if os_id not in _OS_PRESETS and os_id not in _custom_os:
        _custom_os[os_id] = preset


def update_kernel_path(os_id: str, kernel_path: str):
    """更新 OS 的内核路径"""
    preset = get_os_config(os_id)
    preset.kernel_path = kernel_path
    if os_id not in _OS_PRESETS and os_id not in _custom_os:
        _custom_os[os_id] = preset
