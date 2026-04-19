import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Union

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Prompt

    console = Console()
except ModuleNotFoundError:
    class Console:
        def print(self, *args, **kwargs):
            print(*args)

    class Prompt:
        @staticmethod
        def ask(prompt_text, choices=None, default=None):
            options_text = ""
            if choices:
                options_text = f" ({'/'.join(choices)})"
            suffix = f" [{default}]" if default is not None else ""
            value = input(f"{prompt_text}{options_text}{suffix}: ").strip()
            if not value and default is not None:
                value = default
            if choices and value not in choices:
                raise ConversionError(f"输入必须是以下值之一: {', '.join(choices)}")
            return value

    def Panel(renderable, **kwargs):
        return str(renderable)

    console = Console()

FORMAT_META = {
    "a": "FLVX 格式: ip:port|name|listen_port",
    "b": "NY 格式: 多行单条 JSON 对象",
    "c": "ZERO 格式: 支持简化/完整两种 JSON 数组",
}

FORMAT_OPTIONS = {
    "1": "a",
    "2": "b",
    "3": "c",
}

ZERO_STYLE_OPTIONS = {
    "1": "simple",
    "2": "full",
}

ZERO_STYLE_META = {
    "simple": "ZERO 简化格式: dest / listen_port / name / enable_udp",
    "full": "ZERO 完整格式: name / bind / mode / targets / outbound / proxy_protocol / conf / enable_udp",
}

INPUT_END_MARKER = "/end"


class ConversionError(ValueError):
    """Raised when the input payload cannot be converted."""


@dataclass
class PortRecord:
    name: str
    listen_port: Union[int, str]
    dest: List[str]
    enable_udp: Optional[bool] = None
    extras: Dict = field(default_factory=dict)
    zero_mode: Optional[int] = None
    zero_outbound: Optional[str] = None
    zero_proxy_protocol: Optional[int] = None
    zero_conf: Optional[object] = None


def normalize_port(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
        return stripped
    return value


def record_from_simple_mapping(item):
    dest = item.get("dest", [])
    if isinstance(dest, str):
        dest = [dest]
    if not isinstance(dest, list):
        raise ConversionError("字段 dest 必须是字符串数组或字符串。")

    extras = {
        key: value
        for key, value in item.items()
        if key not in {"name", "listen_port", "dest", "enable_udp"}
    }

    return PortRecord(
        name=str(item.get("name", "")).strip(),
        listen_port=normalize_port(item.get("listen_port", "")),
        dest=[str(entry).strip() for entry in dest if str(entry).strip()],
        enable_udp=item.get("enable_udp"),
        extras=extras,
    )


def record_from_zero_full_mapping(item):
    targets = item.get("targets", [])
    if not isinstance(targets, list):
        raise ConversionError("字段 targets 必须是数组。")

    dest = []
    for index, target in enumerate(targets, 1):
        if isinstance(target, str):
            target_text = target.strip()
            if target_text:
                dest.append(target_text)
            continue

        if not isinstance(target, dict):
            raise ConversionError(f"targets 第 {index} 项必须是对象或字符串。")

        host = str(target.get("Host", "")).strip()
        port = normalize_port(target.get("Port", ""))
        if not host:
            continue
        if port == "":
            dest.append(host)
        else:
            dest.append(f"{host}:{port}")

    extras = {
        key: value
        for key, value in item.items()
        if key
        not in {
            "name",
            "bind",
            "mode",
            "targets",
            "outbound",
            "proxy_protocol",
            "conf",
            "enable_udp",
        }
    }

    return PortRecord(
        name=str(item.get("name", "")).strip(),
        listen_port=normalize_port(item.get("bind", "")),
        dest=dest,
        enable_udp=item.get("enable_udp"),
        extras=extras,
        zero_mode=item.get("mode"),
        zero_outbound=item.get("outbound"),
        zero_proxy_protocol=item.get("proxy_protocol"),
        zero_conf=item.get("conf"),
    )


def record_from_mapping(item):
    if not isinstance(item, dict):
        raise ConversionError("JSON 内容必须是对象或对象数组。")

    if "targets" in item or "bind" in item:
        return record_from_zero_full_mapping(item)
    return record_from_simple_mapping(item)


def parse_format_a(text):
    records = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue

        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 3:
            raise ConversionError(f"第 {line_no} 行字段不足，需包含两个 | 分隔符。")

        records.append(
            PortRecord(
                name=parts[1],
                listen_port=normalize_port(parts[2]),
                dest=[parts[0]] if parts[0] else [],
            )
        )
    return records


def parse_json_records(text):
    stripped = text.strip()
    if not stripped:
        raise ConversionError("输入内容为空。")

    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        payload = []
        for line_no, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ConversionError(f"第 {line_no} 行不是有效 JSON: {exc.msg}") from exc

    if isinstance(payload, dict):
        return [record_from_mapping(payload)]
    if isinstance(payload, list):
        return [record_from_mapping(item) for item in payload]

    raise ConversionError("JSON 顶层必须是对象、对象数组，或按行分隔的 JSON 对象。")


def parse_records(text, source_format):
    if source_format == "a":
        return parse_format_a(text)
    if source_format in {"b", "c"}:
        return parse_json_records(text)
    raise ConversionError(f"不支持的源格式: {source_format}")


def record_to_format_b(record):
    payload = {
        "dest": record.dest,
        "listen_port": record.listen_port,
        "name": record.name,
    }
    if record.enable_udp is not None:
        payload["enable_udp"] = record.enable_udp
    payload.update(record.extras)
    return payload


def dest_to_zero_target(dest_text):
    target_text = str(dest_text).strip()
    if not target_text:
        return None

    if ":" not in target_text:
        return {"Host": target_text, "Port": ""}

    host, port = target_text.rsplit(":", 1)
    return {"Host": host, "Port": normalize_port(port)}


def record_to_zero_simple(record):
    payload = {
        "name": record.name,
        "listen_port": record.listen_port,
        "dest": record.dest,
        "enable_udp": True if record.enable_udp is None else record.enable_udp,
    }
    payload.update(record.extras)
    return payload


def record_to_zero_full(record):
    payload = {
        "name": record.name,
        "bind": "" if record.listen_port == "" else str(record.listen_port),
        "mode": 0 if record.zero_mode is None else record.zero_mode,
        "targets": [
            target
            for target in (dest_to_zero_target(dest_text) for dest_text in record.dest)
            if target is not None
        ],
        "outbound": "" if record.zero_outbound is None else record.zero_outbound,
        "proxy_protocol": 0
        if record.zero_proxy_protocol is None
        else record.zero_proxy_protocol,
        "conf": {} if record.zero_conf is None else record.zero_conf,
        "enable_udp": True if record.enable_udp is None else record.enable_udp,
    }
    payload.update(record.extras)
    return payload


def render_records(records, target_format, zero_style="simple"):
    if target_format == "a":
        lines = []
        for record in records:
            dest = record.dest[0] if record.dest else ""
            lines.append(f"{dest}|{record.name}|{record.listen_port}")
        return "\n".join(lines)

    if target_format == "b":
        lines = [
            json.dumps(record_to_format_b(record), ensure_ascii=False)
            for record in records
        ]
        return "\n".join(lines)

    if target_format == "c":
        if zero_style == "simple":
            payload = [record_to_zero_simple(record) for record in records]
        elif zero_style == "full":
            payload = [record_to_zero_full(record) for record in records]
        else:
            raise ConversionError(f"不支持的 ZERO 输出格式: {zero_style}")
        return json.dumps(payload, ensure_ascii=False, indent=2)

    raise ConversionError(f"不支持的目标格式: {target_format}")


def convert_text(text, source_format, target_format, zero_style="simple"):
    if source_format == target_format:
        raise ConversionError("源格式和目标格式不能相同。")

    records = parse_records(text, source_format)
    if not records:
        raise ConversionError("没有解析出可转换的数据。")
    return render_records(records, target_format, zero_style=zero_style)


def read_multiline_input():
    console.print(
        "\n[bold green]请粘贴内容。完成后单独输入一行 /end，或按 Ctrl-D 结束：[/bold green]"
    )
    console.print(
        "[dim]Windows 终端可使用 Ctrl-Z 后回车结束输入。[/dim]"
    )

    lines = []

    while True:
        try:
            line = input()
        except EOFError:
            break

        if line.strip() == INPUT_END_MARKER:
            break

        lines.append(line)

    return "\n".join(lines).strip()


def read_input_text(path_text=None):
    if path_text:
        return Path(path_text).expanduser().read_text(encoding="utf-8")
    return read_multiline_input()


def print_plain(text):
    console.print(text, markup=False, highlight=False)


def choose_format(prompt_text, choices, excluded=None):
    excluded = excluded or set()
    console.print(f"\n[bold]{prompt_text}[/bold]")
    visible_options = []
    for option_no, format_key in FORMAT_OPTIONS.items():
        if format_key not in choices:
            continue
        if format_key in excluded:
            continue
        console.print(f" [bold magenta]{option_no}.[/bold magenta] {FORMAT_META[format_key]}")
        visible_options.append(option_no)

    selected_option = Prompt.ask(
        "请输入序号",
        choices=visible_options,
        default=visible_options[0],
    )
    return FORMAT_OPTIONS[selected_option]


def choose_zero_style():
    console.print("\n[bold]请选择 ZERO 输出格式:[/bold]")
    for option_no, zero_style in ZERO_STYLE_OPTIONS.items():
        console.print(f" [bold magenta]{option_no}.[/bold magenta] {ZERO_STYLE_META[zero_style]}")

    selected_option = Prompt.ask(
        "请输入序号",
        choices=list(ZERO_STYLE_OPTIONS.keys()),
        default="1",
    )
    return ZERO_STYLE_OPTIONS[selected_option]


def interactive_main():
    console.print(
        Panel(
            "[bold cyan]FLUX / NY / ZERO 转发导出转换工具[/bold cyan]\n"
            "[dim]支持 FLUX / NY / ZERO 三种转发导出格式互转，也支持直接读取 JSON 文件[/dim]",
            expand=False,
            border_style="bright_blue",
        )
    )

    source_format = choose_format("请选择输入格式:", ["a", "b", "c"])
    target_format = choose_format(
        "请选择输出格式:",
        ["a", "b", "c"],
        excluded={source_format},
    )
    zero_style = "simple"
    if target_format == "c":
        zero_style = choose_zero_style()

    console.print("\n[bold]请选择输入方式:[/bold]")
    console.print(" [bold magenta]1.[/bold magenta] 直接粘贴内容")
    console.print(" [bold magenta]2.[/bold magenta] 读取本地文件")
    input_mode = Prompt.ask("请输入序号", choices=["1", "2"], default="1")

    input_path = None
    if input_mode == "2":
        input_path = Prompt.ask("请输入文件路径").strip()

    text = read_input_text(input_path)
    if not text:
        console.print("[yellow]无输入内容，程序退出。[/yellow]")
        return

    result = convert_text(text, source_format, target_format, zero_style=zero_style)

    console.print("\n[bold green]转换完成，下面是结果内容：[/bold green]")
    print_plain(result)

    save_path = input("\n如需保存请输入输出文件路径，直接回车跳过: ").strip()
    if save_path:
        resolved_path = Path(save_path).expanduser()
        resolved_path.write_text(result, encoding="utf-8")
        console.print(f"[bold green]已保存到: {resolved_path}[/bold green]")


def build_arg_parser():
    parser = argparse.ArgumentParser(description="A / B / C 三格式端口转换工具")
    parser.add_argument(
        "--from-format",
        dest="source_format",
        choices=["a", "b", "c"],
        help="源格式: a / b / c",
    )
    parser.add_argument(
        "--to-format",
        dest="target_format",
        choices=["a", "b", "c"],
        help="目标格式: a / b / c",
    )
    parser.add_argument(
        "-i",
        "--input",
        dest="input_path",
        help="输入文件路径；不传则从标准输入读取",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output_path",
        help="输出文件路径；不传则打印到标准输出",
    )
    parser.add_argument(
        "--zero-style",
        dest="zero_style",
        choices=["simple", "full"],
        default="simple",
        help="当目标格式为 c 时，指定 ZERO 输出格式: simple / full",
    )
    return parser


def cli_main(args):
    if not args.source_format or not args.target_format:
        interactive_main()
        return

    if args.input_path:
        text = read_input_text(args.input_path)
    else:
        text = sys.stdin.read()

    if not text.strip():
        raise ConversionError("没有读取到输入内容。")

    result = convert_text(
        text,
        args.source_format,
        args.target_format,
        zero_style=args.zero_style,
    )

    if args.output_path:
        Path(args.output_path).expanduser().write_text(result, encoding="utf-8")
        return

    print(result)


def main():
    parser = build_arg_parser()
    args = parser.parse_args()
    cli_main(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]操作已取消[/yellow]")
    except (ConversionError, OSError) as exc:
        console.print(f"[red]转换失败: {exc}[/red]")
        sys.exit(1)
