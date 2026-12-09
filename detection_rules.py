"""Static indicators and their heuristic weights."""

import re

RULES = (
    ("script_shell", 20, "References a shell, script host, or command execution pattern",
     (b"powershell.exe", b"cmd.exe", b"wscript.exe", b"cscript.exe")),
    ("encoded_command", 25, "Contains a marker for encoded commands or Base64 decoding, which may obscure intent",
     (b"-encodedcommand",)),
    ("download_api", 15, "References a command or API that can retrieve remote content",
     (b"urldownloadtofile", b"downloadstring(", b"invoke-webrequest")),
    ("process_memory", 30, "References both remote memory writing and remote thread creation",
     (b"writeprocessmemory", b"createremotethread")),
    ("autorun_registry", 20, "References a Windows logon autorun registry path",
     (br"software\microsoft\windows\currentversion\run",)),
)

# Each rule declares whether all its literals are required.
REQUIRE_ALL = {"process_memory"}

# Contextual alternatives are grouped with their existing rules so related
# strings contribute their weight only once.
COMMAND_PATTERNS = {
    "script_shell": (
        rb"(?<![\w-])(?:powershell|pwsh|wscript|cscript)(?:\.exe)?[ \t]+(?=[-/])",
        rb"(?<![\w-])cmd(?:\.exe)?[ \t]+/[ck](?!\w)",
        rb"(?<![\w-])(?:invoke-expression|iex|start-process)[ \t]+(?=[\w$'\x22(&-])",
    ),
    "encoded_command": (
        rb"(?<![\w-])(?:powershell|pwsh)(?:\.exe)?[ \t]+(?:-[\w-]+[ \t]+){0,6}"
        rb"-(?:encodedcommand|enc|ec)[ \t]+(?=[a-z0-9+/])",
        rb"(?<![\w-])frombase64string[ \t]*\(",
    ),
    "download_api": (
        rb"(?<![\w-])invoke-webrequest[ \t]+(?:-uri[ \t]+)?['\x22]?https?://",
        rb"(?<![\w-])downloadstring\([ \t]*['\x22]?https?://",
        rb"(?<![\w-])(?:invoke-restmethod|start-bitstransfer)[ \t]+(?=[-'\x22h])",
        rb"(?<![\w-])(?:curl|wget)(?:\.exe)?[ \t]+(?:-[\w-]+[ \t]+){0,4}https?://",
        rb"(?<![\w-])certutil(?:\.exe)?[ \t]+-urlcache(?![\w-])",
    ),
}
COMMAND_PATTERNS = {
    rule_id: tuple(re.compile(pattern, re.I) for pattern in patterns)
    for rule_id, patterns in COMMAND_PATTERNS.items()
}

PDF_LIMITATIONS = (
    "Raw-byte PDF inspection skips comments and literal strings. It matches names without parsing objects, "
    "following references, decompressing streams, or decrypting content. Matches cannot establish whether "
    "a viewer would run an action. Embedded content is never executed."
)
PDF_RULES = (
    ("pdf_javascript", 20, "May reference JavaScript that a PDF viewer could run",
     (b"/JavaScript", b"/JS")),
    ("pdf_open_action", 10, "May define a destination or an action triggered when the document opens",
     (b"/OpenAction",)),
    ("pdf_additional_actions", 10, "May bind actions to page, annotation, or form events",
     (b"/AA",)),
    ("pdf_launch", 30, "May request that a viewer launch an application or open an external file",
     (b"/Launch",)),
    ("pdf_embedded_file", 10, "May indicate an attachment that warrants separate inspection",
     (b"/EmbeddedFile",)),
)
