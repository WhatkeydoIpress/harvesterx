"""
constants.py — Static data used across all modules.

Nothing in this file makes network calls — it is pure data.
"""

from __future__ import annotations

import re

# ─────────────────────────────────────────────────────────────────────────────
# DNS
# ─────────────────────────────────────────────────────────────────────────────

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "PTR", "CAA", "DNSKEY", "DS"]

# ─────────────────────────────────────────────────────────────────────────────
# Subdomain wordlist  (used as DNS brute-force fallback after passive OSINT)
# ─────────────────────────────────────────────────────────────────────────────

COMMON_SUBDOMAINS: list[str] = [
    # Web
    "www", "www2", "www3", "web", "web2", "m", "mobile", "wap", "app",
    # Mail
    "mail", "mail2", "smtp", "smtp2", "pop", "pop3", "imap", "webmail", "email",
    "mx", "mx1", "mx2", "mx3", "relay", "mailrelay", "outbound", "inbound",
    # Dev / CI / CD
    "dev", "dev1", "dev2", "dev3", "develop", "development", "staging", "stage",
    "stage1", "test", "test1", "test2", "testing", "qa", "qa1", "uat", "uat1",
    "preprod", "pre-prod", "sandbox", "demo", "demo2", "beta", "alpha", "preview",
    "canary", "rc", "hotfix", "release", "int", "integration",
    "git", "gitlab", "github", "svn", "bitbucket", "jenkins", "ci", "cd",
    "build", "deploy", "pipeline", "runner", "drone", "travis", "circle",
    # Admin / Management
    "admin", "admin2", "portal", "portal2", "dashboard", "panel", "manage",
    "management", "cpanel", "whm", "plesk", "webmin", "webadmin", "control",
    "manager", "sysadmin", "netadmin", "staff",
    # Auth / SSO
    "login", "sso", "auth", "auth2", "oauth", "oauth2", "id", "identity",
    "accounts", "account", "secure", "security", "mfa", "2fa", "otp",
    "saml", "oidc", "keycloak", "okta", "ping",
    # API / Gateway
    "api", "api2", "api3", "api4", "v1", "v2", "v3", "v4", "rest",
    "graphql", "grpc", "gateway", "gw", "proxy", "edge", "apigw",
    "microservices", "services", "service", "rpc", "ws", "websocket",
    "stream", "streaming", "events", "queue", "broker", "kafka",
    # CDN / Static
    "cdn", "cdn1", "cdn2", "static", "static1", "static2", "assets",
    "media", "img", "images", "image", "files", "file", "upload", "uploads",
    "download", "downloads", "transfer", "blob", "storage", "store",
    "res", "resources", "content",
    # Infrastructure / Network
    "ns1", "ns2", "ns3", "ns4", "ns5",
    "vpn", "vpn1", "vpn2", "remote", "rdp", "ssh", "bastion", "jump",
    "jumpbox", "intranet", "internal", "corp", "corporate", "lan", "wan",
    "firewall", "fw", "router", "switch", "nat", "dmz",
    # Cloud / DevOps
    "cloud", "k8s", "kubernetes", "docker", "swarm", "vault", "pki",
    "consul", "nomad", "terraform", "ansible", "puppet", "chef",
    "rancher", "openshift", "helm", "registry", "repo", "nexus", "artifactory",
    # Monitoring / Observability
    "monitor", "monitoring", "grafana", "kibana", "elk", "logstash",
    "prometheus", "alertmanager", "alerts", "status", "health", "uptime",
    "ping", "nagios", "zabbix", "datadog", "splunk", "sentry",
    "logs", "logging", "trace", "tracing", "jaeger", "zipkin",
    # Data / Databases
    "db", "db1", "db2", "db3", "database", "mysql", "postgres", "postgresql",
    "mssql", "oracle", "mariadb", "redis", "redis1", "mongo", "mongodb",
    "elasticsearch", "cassandra", "dynamodb", "neo4j", "influx", "clickhouse",
    "data", "warehouse", "analytics", "bi", "reporting",
    # Collaboration / Docs
    "wiki", "confluence", "jira", "trello", "notion", "slack", "teams",
    "docs", "doc", "help", "kb", "support", "helpdesk", "servicedesk",
    "ticket", "tickets", "chat", "discuss", "forum", "community", "blog",
    # Apps / Products
    "apps", "shop", "store", "ecommerce", "cart", "checkout", "pay",
    "payment", "billing", "invoice", "crm", "erp", "hr", "hrms", "hris",
    "finance", "accounting", "legal", "compliance",
    # File / Share / Collaboration
    "ftp", "ftp2", "sftp", "webdisk", "share", "sharepoint", "onedrive",
    "fileserver", "nfs", "smb", "box", "dropbox", "drive", "sync",
    # Legacy / Backup / Misc
    "old", "old2", "new", "backup", "backup1", "backup2", "bak", "archive",
    "archive1", "exchange", "owa", "autodiscover", "ldap", "ldaps",
    "ad", "dc", "dc1", "dc2", "adfs", "gpo", "wpad",
    "meet", "meeting", "video", "call", "webex", "zoom", "conference",
    "search", "es", "solr", "cache", "memcache", "memcached", "varnish",
    "mail3", "mail4", "imap2", "pop4", "postfix", "dovecot", "spamfilter",
    "antispam", "mx4", "mx5", "relay2", "lists", "mailman", "newsletter",
]

# ─────────────────────────────────────────────────────────────────────────────
# Port list
# ─────────────────────────────────────────────────────────────────────────────

COMMON_PORTS: list[int] = [
    # Remote access / File transfer
    21, 22, 23, 69, 2222, 2022, 8022,
    # Mail
    25, 110, 143, 465, 587, 993, 995,
    # DNS / Directory
    53, 389, 636, 3268, 3269,
    # Web
    80, 443, 4443, 8000, 8008, 8080, 8081, 8082, 8443, 8888, 9000, 9443, 9080,
    3000, 3001, 4000, 4200, 5000, 5001, 7000, 7001, 7443,
    # Windows / SMB / RDP / WinRM
    135, 139, 445, 1433, 3389, 5985, 5986,
    # Databases
    1521, 3306, 5432, 6379, 9200, 9300, 27017, 27018, 5984, 7474, 8086,
    # Message queues
    1883, 4369, 5672, 5671, 9092, 15672, 61616,
    # Misc services
    111, 1723, 2049, 2181, 5900, 6443, 8161, 9090, 9091, 9092, 15672, 50070,
    # Kubernetes / Docker
    2375, 2376, 6443, 8001, 10250,
    # Monitoring
    3100, 4317, 4318, 9090, 9091, 9093,
    # Misc
    6080, 6081, 8010, 8084, 8085, 8086, 8087, 8089, 8090, 8091,
]

# ─────────────────────────────────────────────────────────────────────────────
# Security headers
# ─────────────────────────────────────────────────────────────────────────────

SECURITY_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Referrer-Policy",
    "Permissions-Policy": "Permissions-Policy",
    "X-XSS-Protection": "XSS-Protection (legacy)",
    "Cross-Origin-Opener-Policy": "COOP",
    "Cross-Origin-Embedder-Policy": "COEP",
    "Cross-Origin-Resource-Policy": "CORP",
}

# ─────────────────────────────────────────────────────────────────────────────
# Directory / file brute-force paths
# ─────────────────────────────────────────────────────────────────────────────

COMMON_PATHS: list[str] = [
    # Informational / crawling
    "/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/.well-known/security.txt",
    "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
    # Admin interfaces
    "/admin", "/admin/", "/admin/login", "/admin/login.php", "/administrator",
    "/admin/index.php", "/admin/dashboard", "/admin/panel",
    "/wp-admin", "/wp-login.php", "/wp-config.php", "/wp-json/",
    # CMS
    "/joomla/administrator", "/drupal/user/login", "/typo3/index.php",
    "/umbraco", "/umbraco/login.aspx", "/craft/admin",
    "/ghost/signin", "/ghost", "/_next/static", "/.nuxt",
    # Config files
    "/.env", "/.env.backup", "/.env.local", "/.env.production",
    "/.env.development", "/.env.test", "/.env.staging",
    "/config.php", "/config.yml", "/config.yaml", "/config.json",
    "/configuration.php", "/settings.php", "/settings.py",
    "/database.yml", "/secrets.yml", "/credentials.yml",
    "/application.yml", "/application.properties", "/application.json",
    # Git / VCS
    "/.git/HEAD", "/.git/config", "/.git/COMMIT_EDITMSG",
    "/.gitignore", "/.gitmodules", "/.svn/entries",
    "/.hg/", "/.bzr/", "/CVS/",
    # Backup files
    "/backup", "/backup.zip", "/backup.tar.gz", "/backup.sql", "/backup.tar",
    "/db.sql", "/database.sql", "/dump.sql", "/db_backup.sql",
    "/www.zip", "/site.zip", "/web.zip", "/html.zip",
    # Debug / info pages
    "/phpinfo.php", "/info.php", "/test.php", "/debug", "/trace",
    "/_profiler", "/_profiler/phpinfo", "/telescope",
    # API docs / specs
    "/api", "/api/v1", "/api/v2", "/api/v3", "/api/v4",
    "/api/docs", "/api/swagger", "/api/openapi",
    "/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger-ui/index.html",
    "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/redoc", "/graphql", "/graphiql", "/altair",
    # Auth / Session
    "/login", "/logout", "/register", "/signup", "/forgot-password",
    "/reset-password", "/auth", "/oauth", "/sso",
    # Server info / management
    "/server-status", "/server-info", "/status",
    "/.htaccess", "/.htpasswd", "/web.config",
    # Build artifacts
    "/package.json", "/package-lock.json", "/yarn.lock",
    "/composer.json", "/composer.lock",
    "/requirements.txt", "/Pipfile", "/Pipfile.lock", "/pyproject.toml",
    "/Gemfile", "/Gemfile.lock", "/go.mod", "/go.sum",
    "/Makefile", "/Dockerfile", "/docker-compose.yml", "/docker-compose.yaml",
    # Spring Boot Actuator (very common leak)
    "/actuator", "/actuator/health", "/actuator/info", "/actuator/env",
    "/actuator/configprops", "/actuator/beans", "/actuator/mappings",
    "/actuator/metrics", "/actuator/loggers", "/actuator/heapdump",
    "/actuator/threaddump", "/actuator/shutdown",
    # Health / metrics
    "/health", "/healthz", "/healthcheck", "/ready", "/readiness",
    "/ping", "/metrics", "/stats",
    # Install / setup
    "/setup.php", "/install.php", "/install", "/upgrade.php",
    "/INSTALL.txt", "/CHANGELOG.txt", "/CHANGELOG.md", "/LICENSE",
    # Cloud / misc
    "/.aws/credentials", "/.aws/config",
    "/console", "/phpmyadmin", "/pma", "/myadmin",
]

# ─────────────────────────────────────────────────────────────────────────────
# Technology fingerprint signatures
# ─────────────────────────────────────────────────────────────────────────────

TECH_SIGNATURES: dict = {
    "headers": {
        "X-Powered-By": lambda v: v,
        "Server": lambda v: v,
        "X-Generator": lambda v: v,
        "X-Drupal-Cache": lambda _: "Drupal",
        "X-Shopify-Stage": lambda _: "Shopify",
        "X-Wix-Request-Id": lambda _: "Wix",
        "X-AspNet-Version": lambda v: f"ASP.NET {v}",
        "X-AspNetMvc-Version": lambda v: f"ASP.NET MVC {v}",
        "X-CF-Powered-By": lambda v: f"ColdFusion {v}",
        "X-Litespeed-Cache": lambda _: "LiteSpeed Cache",
        "X-WP-Total": lambda _: "WordPress REST API",
    },
    "html": {
        "WordPress": [r"wp-content", r"wp-includes", r"/wp-json/", r"wp-block"],
        "Drupal": [r"Drupal\.settings", r"drupal\.js", r"sites/default/files", r"data-drupal"],
        "Joomla": [r"/components/com_", r"Joomla!", r"/media/jui/"],
        "Magento": [r"Mage\.", r"/skin/frontend/", r"mage/cookies\.js"],
        "Shopify": [r"cdn\.shopify\.com", r"shopify\.com/s/", r"Shopify\.theme"],
        "Squarespace": [r"squarespace\.com", r"static1\.squarespace"],
        "Wix": [r"wix\.com", r"wixstatic\.com", r"wixsite\.com"],
        "Laravel": [r"laravel_session", r"Laravel", r"csrf-token.*laravel"],
        "Django": [r"csrfmiddlewaretoken", r"django", r"__admin_media_prefix__"],
        "Flask": [r"Werkzeug", r"flask", r"wtf_csrf_token"],
        "Ruby on Rails": [r"rails", r"authenticity_token", r"data-remote=\"true\""],
        "React": [r"react\.development\.js", r"react-dom", r"__REACT", r"_reactRootContainer"],
        "Vue.js": [r"vue\.js", r"__vue__", r"v-bind", r"v-model", r"data-v-"],
        "Angular": [r"ng-version", r"angular\.js", r"ng-app", r"ng-controller"],
        "Next.js": [r"__NEXT_DATA__", r"_next/static", r"next/dist"],
        "Gatsby": [r"gatsby-", r"___gatsby", r"__gatsby"],
        "Nuxt.js": [r"__nuxt", r"_nuxt/", r"__NUXT__"],
        "Svelte": [r"svelte", r"__svelte"],
        "Bootstrap": [r"bootstrap\.min\.css", r"bootstrap\.js", r"bootstrap\.bundle"],
        "Tailwind": [r"tailwind", r"tailwindcss"],
        "jQuery": [r"jquery\.min\.js", r"jquery-", r"jQuery\(document\)"],
        "Cloudflare": [r"__cfduid", r"cf-ray", r"cloudflare", r"cf_clearance"],
        "AWS CloudFront": [r"X-Cache.*CloudFront", r"AmazonS3", r"CloudFront"],
        "Fastly": [r"X-Served-By.*cache", r"Fastly-Debug", r"fastly"],
        "Google Analytics": [r"google-analytics\.com/analytics\.js", r"gtag\(", r"UA-\d"],
        "Google Tag Manager": [r"googletagmanager\.com", r"GTM-"],
        "HubSpot": [r"js\.hubspot\.com", r"hbspt\.", r"\_hsq"],
        "Intercom": [r"widget\.intercom\.io", r"intercomSettings"],
        "Zendesk": [r"zendesk\.com/embeddable", r"zE\("],
        "Sentry": [r"sentry\.io", r"Sentry\.init"],
        "Stripe": [r"js\.stripe\.com", r"Stripe\("],
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# Google / multi-engine dork templates
# ─────────────────────────────────────────────────────────────────────────────

DORK_TEMPLATES: list[tuple[str, str, str]] = [
    # (engine, label, query_template)
    # Google dorks
    ("Google", "Site overview", "site:{domain}"),
    ("Google", "Login pages", 'site:{domain} inurl:login OR inurl:signin OR inurl:admin'),
    ("Google", "Exposed docs", "site:{domain} filetype:pdf OR filetype:doc OR filetype:xlsx"),
    ("Google", "Config files", "site:{domain} filetype:env OR filetype:yaml OR filetype:json"),
    ("Google", "Error messages", 'site:{domain} "fatal error" OR "stack trace" OR "Warning:" OR "exception"'),
    ("Google", "Directory listings", 'site:{domain} intitle:"index of" OR intitle:"directory listing"'),
    ("Google", "Exposed Git", "site:{domain} inurl:.git OR inurl:.gitignore"),
    ("Google", "Backup files", "site:{domain} filetype:bak OR filetype:old OR filetype:backup OR filetype:zip"),
    ("Google", "DB dumps", "site:{domain} filetype:sql OR filetype:db OR filetype:sqlite"),
    ("Google", "API keys in JS", 'site:{domain} filetype:js "api_key" OR "apikey" OR "secret" OR "token"'),
    ("Google", "Subdomains", "site:*.{domain} -site:www.{domain}"),
    ("Google", "Password files", 'site:{domain} inurl:passwd OR inurl:password OR inurl:credentials'),
    ("Google", "Admin panels", 'site:{domain} intitle:"admin" OR intitle:"dashboard" OR intitle:"control panel"'),
    ("Google", "S3 buckets", f'site:s3.amazonaws.com "{{domain}}"'),
    ("Google", "Sensitive params", 'site:{domain} inurl:"?file=" OR inurl:"?path=" OR inurl:"?page=" OR inurl:"?include="'),
    ("Google", "Exposed logs", 'site:{domain} filetype:log OR inurl:log OR inurl:logs'),
    ("Google", "Open redirect", 'site:{domain} inurl:redirect= OR inurl:return= OR inurl:url= OR inurl:next='),
    ("Google", "phpMyAdmin", 'site:{domain} intitle:phpMyAdmin OR inurl:phpmyadmin'),
    # Paste sites
    ("Paste", "Pastebin leaks", 'site:pastebin.com "{domain}"'),
    ("Paste", "GitHub Gist leaks", 'site:gist.github.com "{domain}"'),
    ("Paste", "Hastebin leaks", 'site:hastebin.com "{domain}"'),
    # Social / HR intelligence
    ("SOCINT", "LinkedIn employees", 'site:linkedin.com/in "{domain}"'),
    ("SOCINT", "LinkedIn company", 'site:linkedin.com/company "{domain}"'),
    ("SOCINT", "LinkedIn jobs", 'site:linkedin.com/jobs "{domain}"'),
    ("SOCINT", "Indeed jobs", 'site:indeed.com "{domain}"'),
    # Code repositories
    ("Code", "GitHub code", 'site:github.com "{domain}"'),
    ("Code", "GitLab code", 'site:gitlab.com "{domain}"'),
    ("Code", "Bitbucket code", 'site:bitbucket.org "{domain}"'),
    # Shodan / Censys
    ("Shodan", "Hostname search", 'hostname:"{domain}"'),
    ("Shodan", "SSL cert", 'ssl:"{domain}"'),
    ("Shodan", "HTTP title", 'http.title:"{domain}"'),
    ("Censys", "Domain cert", 'parsed.names: {domain}'),
]

# ─────────────────────────────────────────────────────────────────────────────
# Social media platform URL templates
# Used by: advanced.run_social_discovery()
# ─────────────────────────────────────────────────────────────────────────────

SOCIAL_PLATFORMS: dict[str, str] = {
    "LinkedIn Company": "https://www.linkedin.com/company/{name}",
    "Twitter/X": "https://twitter.com/{name}",
    "GitHub": "https://github.com/{name}",
    "Facebook": "https://www.facebook.com/{name}",
    "Instagram": "https://www.instagram.com/{name}",
    "YouTube": "https://www.youtube.com/@{name}",
    "Reddit": "https://www.reddit.com/r/{name}",
    "TikTok": "https://www.tiktok.com/@{name}",
    "Pinterest": "https://www.pinterest.com/{name}",
    "Medium": "https://medium.com/@{name}",
    "Crunchbase": "https://www.crunchbase.com/organization/{name}",
    "AngelList": "https://angel.co/company/{name}",
}

# ─────────────────────────────────────────────────────────────────────────────
# DKIM selectors to probe
# ─────────────────────────────────────────────────────────────────────────────

DKIM_SELECTORS: list[str] = [
    "google", "default", "selector1", "selector2", "selector3",
    "k1", "k2", "k3", "mail", "email", "smtp", "dkim", "dkim1", "dkim2",
    "key1", "key2", "key3", "postmark", "pm", "zoho",
    "mailchimp", "mc", "mandrill", "sendgrid", "sg", "s1", "s2",
    "amazon", "ses", "em", "em1", "em2", "em3",
    "mxvault", "scph", "mta", "mta1", "smtp1",
    "mailjet", "mj", "sparkpost", "sp",
    "litesrv", "google1", "google2", "gm1", "gm2",
    "sig1", "sig2", "protonmail", "pm1", "pm2",
    "dkim-2048", "20161025", "20200601", "2022", "2023", "2024",
]

# ─────────────────────────────────────────────────────────────────────────────
# Compiled regular expressions
# ─────────────────────────────────────────────────────────────────────────────

EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
)

PHONE_RE = re.compile(
    r"(?<!\d)(\+?(?:\d[\s\-\.]?){7,14}\d)(?!\d)"
)

# Comprehensive secret pattern — covers most common credential types
SECRET_RE = re.compile(
    r"(?i)(?:"
    # Variable assignment patterns: key = "value", key: value
    r'(?:api[_\-]?key|secret[_\-]?key|access[_\-]?token|auth[_\-]?token'
    r'|password|passwd|pwd|pass|bearer|private[_\-]?key|client[_\-]?secret'
    r'|aws[_\-]?access[_\-]?key|aws[_\-]?secret|stripe[_\-]?(?:secret|publishable)[_\-]?key'
    r'|github[_\-]?token|gitlab[_\-]?token|slack[_\-]?token|slack[_\-]?webhook'
    r'|twilio[_\-]?(?:auth|account)[_\-]?(?:token|sid)'
    r'|sendgrid[_\-]?(?:api[_\-]?)?key|mailgun[_\-]?(?:api[_\-]?)?key'
    r'|firebase[_\-]?(?:api[_\-]?)?key|google[_\-]?(?:api[_\-]?)?key'
    r'|heroku[_\-]?api[_\-]?key|digitalocean[_\-]?token'
    r'|jwt[_\-]?secret|encryption[_\-]?key|signing[_\-]?key'
    r'|database[_\-]?(?:url|password)|db[_\-]?(?:pass|password)'
    r'|connection[_\-]?string|mongodb[_\-]?uri|redis[_\-]?url'
    r'|secret|token|credential|apikey|api_key|accesskey|access_key)'
    r')\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{8,128})["\']?'
)

# Extended endpoint pattern — also matches versioned paths
ENDPOINT_RE = re.compile(
    r'["`\'](\/(?:api|v\d+|rest|graphql|endpoint|rpc|internal|private|public)'
    r'(?:\/[\w\-\{\}\.@]+){0,8})["`\']',
    re.IGNORECASE,
)

# AWS credential patterns
AWS_KEY_RE = re.compile(r'\b(AKIA[0-9A-Z]{16})\b')
AWS_SECRET_RE = re.compile(r'(?i)aws.{0,20}secret.{0,20}["\']([A-Za-z0-9/+=]{40})["\']')

# JWT token pattern
JWT_RE = re.compile(r'\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b')

# Generic high-entropy string (potential secret) — 32+ hex chars
HIGH_ENTROPY_HEX_RE = re.compile(r'\b[a-fA-F0-9]{32,}\b')

# HTTP status code → Rich color mapping
STATUS_COLORS: dict[int, str] = {
    200: "bold green", 201: "bold green", 204: "bold green",
    301: "yellow", 302: "yellow", 307: "yellow", 308: "yellow",
    401: "bold red", 403: "bold red",
    500: "red", 503: "red",
}
