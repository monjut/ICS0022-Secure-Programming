"""Source hygiene and architecture conformance (Checkpoint 1 section 2: what each
component must never do), checked by reading the code."""
import ast
import glob
import os
import unicodedata
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "pwmanager")


def modules():
    for path in sorted(glob.glob(os.path.join(PACKAGE, "*.py"))):
        with open(path, encoding="utf-8") as f:
            yield os.path.basename(path)[:-3], ast.parse(f.read(), path)


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def imported_roots(tree):
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node, dotted(node.func)


class DangerousConstructs(unittest.TestCase):
    BANNED_CALLS = {"eval", "exec", "compile", "os.system", "os.popen", "os.execv", "os.execl",
                    "os.spawnl", "pickle.load", "pickle.loads", "marshal.loads", "yaml.load",
                    "subprocess.getoutput", "subprocess.getstatusoutput", "__import__"}
    BANNED_IMPORTS = {"pickle", "marshal", "shelve", "yaml", "telnetlib", "ftplib"}

    def test_no_dynamic_code_execution_or_unsafe_deserialisation(self):
        for name, tree in modules():
            for node, fn in calls(tree):
                self.assertNotIn(fn, self.BANNED_CALLS, msg=f"{name}.py calls {fn}")
            self.assertFalse(imported_roots(tree) & self.BANNED_IMPORTS, msg=name)

    def test_shell_is_never_enabled(self):
        for name, tree in modules():
            for node, fn in calls(tree):
                for kw in node.keywords:
                    if kw.arg == "shell":
                        self.fail(f"{name}.py passes shell= to {fn}")

    def test_subprocess_commands_are_never_built_from_strings(self):
        for name, tree in modules():
            for node, fn in calls(tree):
                if fn in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"):
                    first = node.args[0]
                    self.assertNotIsInstance(first, (ast.Constant, ast.JoinedStr, ast.BinOp),
                                             msg=f"{name}.py builds a command from a string")

    def test_no_bare_except_or_assert_for_security_checks(self):
        for name, tree in modules():
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, msg=f"{name}.py has a bare except")
                self.assertNotIsInstance(node, ast.Assert, msg=f"{name}.py uses assert (stripped by -O)")

    def test_random_values_come_from_secrets_or_urandom_not_random(self):
        for name, tree in modules():
            self.assertNotIn("random", imported_roots(tree), msg=name)


class SourceTextHygiene(unittest.TestCase):
    """'Trojan Source' guard: no invisible, bidirectional-control or odd line
    separator characters may be hidden inside source or documentation files.
    Test data that needs such characters must spell them as \\uXXXX escapes."""

    FORBIDDEN = {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}

    def test_no_invisible_or_bidi_characters_in_source_or_docs(self):
        patterns = ["pwmanager/*.py", "tests/*.py", "*.md", "requirements.txt"]
        files = [p for pattern in patterns for p in glob.glob(os.path.join(ROOT, pattern))]
        self.assertGreater(len(files), 10)
        for path in files:
            with open(path, encoding="utf-8", newline="") as f:
                text = f.read()
            for i, ch in enumerate(text):
                if unicodedata.category(ch) in self.FORBIDDEN and ch not in "\n\t":
                    self.fail(f"{os.path.relpath(path, ROOT)} offset {i}: U+{ord(ch):04X} "
                              f"({unicodedata.category(ch)}); write it as an escape sequence")

    def test_source_files_are_utf8_with_unix_newlines(self):
        for path in glob.glob(os.path.join(PACKAGE, "*.py")):
            with open(path, "rb") as f:
                raw = f.read()
            raw.decode("utf-8")
            self.assertNotIn(b"\r", raw, msg=os.path.basename(path))


class ComponentBoundaries(unittest.TestCase):
    """The 'Must never' column of the Checkpoint 1 architecture table."""

    CIPHER_LIBS = {"cryptography", "argon2", "hashlib", "hmac_sha"}

    def tree(self, name):
        return dict(modules())[name]

    def uses_open(self, tree):
        return any(fn in ("open", "os.open", "io.open", "os.fdopen") for _, fn in calls(tree))

    def test_interface_does_no_crypto_and_no_vault_file_io(self):
        tree = self.tree("cli")
        self.assertFalse(imported_roots(tree) & self.CIPHER_LIBS)
        self.assertFalse(self.uses_open(tree))

    def test_user_management_never_touches_ciphers_or_files(self):
        tree = self.tree("users")
        self.assertFalse(imported_roots(tree) & self.CIPHER_LIBS)
        self.assertFalse(self.uses_open(tree))

    def test_encryption_component_never_reads_or_writes_files(self):
        tree = self.tree("crypto")
        self.assertFalse(self.uses_open(tree))
        self.assertFalse({fn for _, fn in calls(tree)} & {"os.replace", "os.rename", "os.remove", "os.unlink"})

    def test_storage_never_sees_keys_or_ciphers(self):
        self.assertFalse(imported_roots(self.tree("storage")) & {"cryptography", "argon2"})

    def test_validation_and_body_are_pure(self):
        for name in ("validation", "body"):
            tree = self.tree(name)
            self.assertFalse(self.uses_open(tree), msg=name)
            self.assertFalse(imported_roots(tree) & ({"subprocess", "socket"} | self.CIPHER_LIBS), msg=name)

    def test_audit_is_the_only_logging_user_and_never_prints(self):
        for name, tree in modules():
            if name != "audit":
                self.assertNotIn("logging", imported_roots(tree), msg=name)
        for name, tree in modules():
            if name in ("audit", "crypto", "storage", "users", "body", "validation", "secure"):
                self.assertNotIn("print", {fn for _, fn in calls(tree)}, msg=f"{name} prints")

    def test_no_network_access_anywhere(self):
        for name, tree in modules():
            self.assertFalse(imported_roots(tree) & {"socket", "urllib3", "requests", "http", "ssl"}, msg=name)


if __name__ == "__main__":
    unittest.main()
