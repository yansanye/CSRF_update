# 把 Python 源码解析成 JSON 语法树。只做解析（ast.parse），不执行任何代码。
# 输入（stdin）：{"files": [{"path": "...", "source": "..."}]}
# 输出（stdout）：{path: {"ok": true, "ast": {...}} | {"ok": false, "error": "..."}}
import ast
import json
import sys

sys.setrecursionlimit(20000)
LOC = ("lineno", "col_offset", "end_lineno", "end_col_offset")


def conv(n):
    if isinstance(n, ast.AST):
        d = {"_t": type(n).__name__}
        for a in LOC:
            if hasattr(n, a):
                d[a] = getattr(n, a)
        for f in n._fields:
            d[f] = conv(getattr(n, f, None))
        return d
    if isinstance(n, list):
        return [conv(x) for x in n]
    if n is None or isinstance(n, (str, bool, int)):
        return n
    if isinstance(n, float):
        return n if n == n and n not in (float("inf"), float("-inf")) else None
    return {"_t": "Opaque", "repr": type(n).__name__}  # bytes / complex / Ellipsis 等


def main():
    data = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    out = {}
    for f in data.get("files", []):
        try:
            out[f["path"]] = {"ok": True, "ast": conv(ast.parse(f["source"], filename=f["path"]))}
        except SyntaxError as e:
            out[f["path"]] = {"ok": False, "error": "语法错误：%s（第 %s 行）" % (e.msg, e.lineno)}
        except Exception as e:  # noqa: BLE001
            out[f["path"]] = {"ok": False, "error": "解析失败：%s" % type(e).__name__}
    sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))


main()
