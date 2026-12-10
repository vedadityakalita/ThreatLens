// Static indicators ported from detection_rules.py and analyzer.py.
const ZIP_EXTENSIONS = [
    ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar",
    ".apk", ".odt", ".ods", ".odp", ".epub", ".whl",
];

export const SIGNATURES = [
    [[0x25, 0x50, 0x44, 0x46, 0x2d], "PDF", [".pdf"]],
    [[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], "PNG", [".png"]],
    [[0xff, 0xd8, 0xff], "JPEG", [".jpg", ".jpeg", ".jpe"]],
    [[0x47, 0x49, 0x46, 0x38, 0x37, 0x61], "GIF", [".gif"]],
    [[0x47, 0x49, 0x46, 0x38, 0x39, 0x61], "GIF", [".gif"]],
    [[0x50, 0x4b, 0x03, 0x04], "ZIP", ZIP_EXTENSIONS],
    [[0x50, 0x4b, 0x05, 0x06], "ZIP", ZIP_EXTENSIONS],
    [[0x50, 0x4b, 0x07, 0x08], "ZIP", ZIP_EXTENSIONS],
    [[0x1f, 0x8b], "GZIP", [".gz", ".tgz"]],
    [[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], "7-Zip", [".7z"]],
    [[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], "RAR", [".rar"]],
    [[0x7f, 0x45, 0x4c, 0x46], "ELF", [".elf", ".so", ".o", ".bin"]],
    [[0x4d, 0x5a], "Windows MZ executable", [".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi"]],
    [[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], "OLE compound file",
        [".doc", ".xls", ".ppt", ".msi", ".msg", ".vsd", ".ole"]],
];
export const EXECUTABLE_EXTENSIONS = [".bat", ".cmd", ".com", ".cpl", ".dll", ".exe", ".hta", ".js", ".jse", ".lnk", ".msi", ".pif", ".ps1", ".scr", ".vbe", ".vbs", ".wsf", ".wsh"];
export const DOCUMENT_EXTENSIONS = [".csv", ".doc", ".docx", ".gif", ".jpeg", ".jpg", ".mp3", ".mp4", ".pdf", ".png", ".ppt", ".pptx", ".rtf", ".svg", ".txt", ".xls", ".xlsx", ".zip"];
export const COMPRESSED_TYPES = ["7-Zip", "GIF", "GZIP", "JPEG", "PDF", "PNG", "RAR", "ZIP"];
export const RULES = [
    [
        "script_shell",
        20,
        "References a shell, script host, or command execution pattern",
        [
            "powershell.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe"
        ]
    ],
    [
        "encoded_command",
        25,
        "Contains a marker for encoded commands or Base64 decoding, which may obscure intent",
        [
            "-encodedcommand"
        ]
    ],
    [
        "download_api",
        15,
        "References a command or API that can retrieve remote content",
        [
            "urldownloadtofile",
            "downloadstring(",
            "invoke-webrequest"
        ]
    ],
    [
        "process_memory",
        30,
        "References both remote memory writing and remote thread creation",
        [
            "writeprocessmemory",
            "createremotethread"
        ]
    ],
    [
        "autorun_registry",
        20,
        "References a Windows logon autorun registry path",
        [
            "software\\microsoft\\windows\\currentversion\\run"
        ]
    ]
];
export const REQUIRE_ALL = [
    "process_memory"
];
export const WEAK_COMMAND_RULES = [
    "download_api",
    "encoded_command",
    "script_shell"
];
export const COMMAND_PATTERNS = {
    "script_shell": [
        "(?<![\\w-])(?:powershell|pwsh|wscript|cscript)(?:\\.exe)?[ \\t]+(?=[-/])",
        "(?<![\\w-])cmd(?:\\.exe)?[ \\t]+/[ck](?!\\w)",
        "(?<![\\w-])(?:invoke-expression|iex|start-process)[ \\t]+(?=[\\w$'\\x22(&-])"
    ],
    "encoded_command": [
        "(?<![\\w-])(?:powershell|pwsh)(?:\\.exe)?[ \\t]+(?:-[\\w-]+[ \\t]+){0,6}-(?:encodedcommand|enc|ec)[ \\t]+(?=[a-z0-9+/])",
        "(?<![\\w-])frombase64string[ \\t]*\\("
    ],
    "download_api": [
        "(?<![\\w-])invoke-webrequest[ \\t]+(?:-uri[ \\t]+)?['\\x22]?https?://",
        "(?<![\\w-])downloadstring\\([ \\t]*['\\x22]?https?://",
        "(?<![\\w-])(?:invoke-restmethod|start-bitstransfer)[ \\t]+(?=[-'\\x22h])",
        "(?<![\\w-])(?:curl|wget)(?:\\.exe)?[ \\t]+(?:-[\\w-]+[ \\t]+){0,4}https?://",
        "(?<![\\w-])certutil(?:\\.exe)?[ \\t]+-urlcache(?![\\w-])"
    ]
};
export const PDF_LIMITATIONS = "Raw-byte PDF inspection skips comments and literal strings. It matches names without parsing objects, following references, decompressing streams, or decrypting content. Matches cannot establish whether a viewer would run an action. Embedded content is never executed.";
export const PDF_RULES = [
    [
        "pdf_javascript",
        20,
        "May reference JavaScript that a PDF viewer could run",
        [
            "/JavaScript",
            "/JS"
        ]
    ],
    [
        "pdf_open_action",
        10,
        "May define a destination or an action triggered when the document opens",
        [
            "/OpenAction"
        ]
    ],
    [
        "pdf_additional_actions",
        10,
        "May bind actions to page, annotation, or form events",
        [
            "/AA"
        ]
    ],
    [
        "pdf_launch",
        30,
        "May request that a viewer launch an application or open an external file",
        [
            "/Launch"
        ]
    ],
    [
        "pdf_embedded_file",
        10,
        "May indicate an attachment that warrants separate inspection",
        [
            "/EmbeddedFile"
        ]
    ]
];
