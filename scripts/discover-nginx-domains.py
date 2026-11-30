#!/usr/bin/env python3
"""Export Nginx server names and the paths of the files that declare them."""

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


CONFIG_HEADER = re.compile(r"^# configuration file (/.+):$", re.MULTILINE)
TOKEN = re.compile(
    r"""\s+|\#[^\n]*|(?P<separator>[{};])|"""
    r"""(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
    r"""(?:\\.|\$\{[^}]*\}|[^\s{};\\])+)""",
    re.DOTALL,
)
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = rf"{LABEL}(?:\.{LABEL})*"
DOMAIN = re.compile(rf"(?:(?:\*\.|\.){HOSTNAME}|{HOSTNAME}(?:\.\*)?)")
ESCAPES = {"t": "\t", "r": "\r", "n": "\n", '"': '"', "'": "'", "\\": "\\"}
LOCATION_BLOCKS = {"location", "if", "limit_except"}


@dataclass
class Directive:
    words: list
    raw_words: list
    children: list = None


def config_files(dump):
    headers = list(CONFIG_HEADER.finditer(dump))
    if not headers:
        raise ValueError("nginx -T did not return any configuration files")
    files = {}
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(dump)
        files[header[1]] = dump[header.end() + 1:end]
    return files


def domain_configs(files):
    domains = defaultdict(set)
    for path, contents in files.items():
        directive = []
        for token in TOKEN.finditer(contents):
            value = token.group("value")
            if value is not None:
                if value.startswith(('"', "'")):
                    value = value[1:-1]
                directive.append(value)
                continue

            separator = token.group("separator")
            if separator is None:
                continue
            if separator == ";" and directive and directive[0] == "server_name":
                for value in directive[1:]:
                    name = value.lower().rstrip(".")
                    if DOMAIN.fullmatch(name):
                        domains[name].add(path)
            directive.clear()

    return {name: sorted(paths) for name, paths in sorted(domains.items())}


def parse_file(path, contents):
    blocks = [[]]
    words = []
    line = 1
    offset = 0
    for token in TOKEN.finditer(contents):
        line += contents.count("\n", offset, token.start())
        value = token["value"]
        separator = token["separator"]
        if value is not None:
            words.append(value)
        elif separator == "}":
            if words or len(blocks) == 1:
                raise ValueError(f"{path}:{line}: unexpected closing brace")
            blocks.pop()
        elif separator is not None:
            if not words:
                raise ValueError(f"{path}:{line}: missing directive")
            values = [unquote(word) for word in words]
            children = [] if separator == "{" else None
            blocks[-1].append(Directive(values, words, children))
            if children is not None:
                blocks.append(children)
            words = []
        line += token[0].count("\n")
        offset = token.end()
    if words or len(blocks) != 1:
        raise ValueError(f"{path}:{line}: incomplete directive or block")
    return blocks[0]


def unquote(word):
    if word.startswith(('"', "'")):
        word = word[1:-1]
    return re.sub(r"\\(.)", lambda match: ESCAPES.get(match[1], match[0]), word, flags=re.S)


def glob_matches(path, pattern):
    parts = path.split("/")
    masks = pattern.split("/")
    return len(parts) == len(masks) and all(
        (not part.startswith(".") or mask.startswith("."))
        and fnmatch.fnmatchcase(part, mask)
        for part, mask in zip(parts, masks)
    )


def expanded(directives, files, config_dir, stack):
    for directive in directives:
        if directive.words[0] != "include":
            yield directive
            continue
        include = directive.words[1]
        pattern = os.path.join(config_dir, include)
        if any(char in include for char in "*?["):
            paths = sorted(path for path in files if glob_matches(path, pattern))
        elif pattern in files:
            paths = [pattern]
        else:
            raise ValueError(f"include missing from nginx -T output: {pattern}")
        for path in paths:
            if path in stack:
                raise ValueError(f"recursive include: {path}")
            yield from expanded(files[path], files, config_dir, (*stack, path))


def nginx_paths(binary, prefix):
    version = subprocess.run([binary, "-V"], check=True, capture_output=True, text=True)
    flags = {}
    for line in (version.stderr + "\n" + version.stdout).splitlines():
        if line.startswith("configure arguments:"):
            for argument in shlex.split(line.partition(":")[2]):
                name, _, value = argument.partition("=")
                flags[name] = value
    return (
        os.path.abspath(prefix or flags.get("--prefix") or "/usr/local/nginx"),
        flags.get("--http-log-path") or "logs/access.log",
        flags.get("--error-log-path") or "logs/error.log",
    )


def file_target(value, prefix, kind, format_name=None):
    if value.startswith("syslog:"):
        return None
    if kind == "error" and (value == "stderr" or value.startswith("memory:")):
        return None
    if kind != "error" and "$" in value:
        return None
    path = os.path.join(prefix, value)
    if os.path.normpath(path).startswith(("/dev/", "/proc/")):
        return None
    return path, (kind, format_name)


def effective_logs(directives, inherited, prefix):
    access = []
    errors = []
    access_off = False
    for directive in directives:
        name, *args = directive.words
        if name == "access_log":
            if args[0] == "off":
                access_off = True
            else:
                format_name = args[1] if len(args) > 1 else "combined"
                compressed = any(option.split("=", 1)[0] == "gzip" for option in args[2:])
                access.append(file_target(args[0], prefix, "gzip" if compressed else "access",
                                          format_name))
        elif name == "error_log":
            errors.append(file_target(args[0], prefix, "error"))
    return ([] if access_off else access or inherited[0], errors or inherited[1])


def inventory(contents, prefix, access_default, error_default):
    files = {path: parse_file(path, body) for path, body in contents.items()}
    root = next(iter(files))
    config_dir = os.path.dirname(root)

    def expand(directives):
        return list(expanded(directives, files, config_dir, ()))

    def collect(directives, inherited, paths):
        logs = effective_logs(directives, inherited, prefix)
        for target in logs[0] + logs[1]:
            if target is not None:
                path, encoding = target
                encodings[path].add(encoding)
                paths.add(path)
        for directive in directives:
            if directive.words[0] in LOCATION_BLOCKS and directive.children is not None:
                collect(expand(directive.children), logs, paths)

    defaults = ([file_target(access_default, prefix, "access", "combined")],
                [file_target(error_default, prefix, "error")])
    root_directives = expand(files[root])
    main_logs = effective_logs(root_directives, defaults, prefix)
    formats = {}
    domains = defaultdict(set)
    encodings = defaultdict(set)
    for http in root_directives:
        if http.words != ["http"] or http.children is None:
            continue
        http_directives = expand(http.children)
        http_logs = effective_logs(http_directives, main_logs, prefix)
        for directive in http_directives:
            if directive.words[0] == "log_format":
                formats[directive.words[1]] = " ".join(directive.raw_words) + ";"
            if directive.words != ["server"] or directive.children is None:
                continue
            children = expand(directive.children)
            paths = set()
            collect(children, http_logs, paths)
            for item in children:
                if item.words[0] != "server_name":
                    continue
                for raw_name in item.words[1:]:
                    name = raw_name.lower().rstrip(".")
                    if DOMAIN.fullmatch(name):
                        domains[name].update(paths)

    sources = {}
    for path, variants in sorted(encodings.items()):
        if len(variants) != 1:
            continue
        kind, name = next(iter(variants))
        if kind == "error":
            sources[path] = {"format": "nginx_error"}
        elif kind == "access" and name == "combined":
            sources[path] = {"format": "nginx_combined"}
        elif kind == "access" and name in formats:
            sources[path] = {"format": "nginx_custom", "log_format": formats[name]}

    return {
        "domains": {
            domain: sorted(paths.intersection(sources))
            for domain, paths in sorted(domains.items())
        },
        "log_sources": sources,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", default="nginx", help="path to the Nginx executable")
    parser.add_argument(
        "-c", "--config", help="use this Nginx configuration file (nginx -c)"
    )
    parser.add_argument("-p", "--prefix", help="use this Nginx prefix (nginx -p)")
    parser.add_argument("--with-logs", action="store_true", help="include HTTP log destinations")
    parser.add_argument("output_file", nargs="?", type=Path, help="write JSON to this file")
    parser.add_argument("-o", "--output", type=Path, help="write JSON to this file")
    args = parser.parse_args()
    if args.output_file and args.output:
        parser.error("specify the output file either as an argument or with -o")
    output = args.output_file or args.output

    command = [args.nginx, "-T"]
    if args.config:
        command.extend(["-c", args.config])
    if args.prefix:
        command.extend(["-p", args.prefix])

    try:
        result = subprocess.run(
            command, check=True, capture_output=True, text=True, errors="surrogateescape"
        )
        files = config_files(result.stdout)
        if args.with_logs:
            report = inventory(files, *nginx_paths(args.nginx, args.prefix))
            for line in result.stderr.splitlines():
                if "[warn]" in line:
                    print(line, file=sys.stderr)
            count = len(report["domains"])
        else:
            report = domain_configs(files)
            count = len(report)
        document = json.dumps(report, indent=2) + "\n"
        if output:
            output.write_text(document, encoding="utf-8")
            print(f"Saved {count} server name(s) to {output.absolute()}", file=sys.stderr)
        else:
            sys.stdout.write(document)
    except subprocess.CalledProcessError as error:
        detail = error.stderr.strip() or f"exit status {error.returncode}"
        print(f"{' '.join(error.cmd)} failed: {detail}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
