# config.py

# ══════════════════════════════════════════════════════════════════════════════
# LOGGING 
# ══════════════════════════════════════════════════════════════════════════════

logger        = logging.getLogger("easm_p2")
logger.setLevel(logging.INFO)
_log_fmt      = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
_console      = logging.StreamHandler()
_console.setFormatter(_log_fmt)
logger.addHandler(_console)


# ══════════════════════════════════════════════════════════════════════════════
# CONFIG
# ══════════════════════════════════════════════════════════════════════════════

STANDARD_PORTS = [80, 443, 8080, 8443]

DEEP_PORTS = [
    8888, 9000, 9443, 4443,
    8090, 7990,         # Confluence / Jira
    6443,               # Kubernetes API
    2376,               # Docker daemon (unauthenticated)
    3000,               # Grafana / dev apps
    9090,               # Prometheus
    9200, 9300,         # Elasticsearch
    15672,              # RabbitMQ management UI
    8161,               # ActiveMQ
    4848,               # GlassFish admin
    10250,              # Kubelet API
    5601,               # Kibana
    3306, 5432, 1433,   # DB ports (should never be public)
    22, 21,             # SSH / FTP
]

HIGH_RISK_KEYWORDS = [
    "cyberark", "pvwa", "conjur", "epv",
    "vpn", "webvpn",
    "cisco", "ise",
    "jira", "confluence", "atlassian",
    "atlantis",
    "staging", "stage",
    "mgt", "mgmt", "management",
    "corp", "internal",
    "github", "gitlab",
    "swagger", "api-docs",
    "contrast",
    "sso", "idp", "login", "auth",
    "admin", "portal",
    "kubernetes", "k8s",
    "jenkins", "grafana", "kibana", "prometheus",
]

CRITICAL_PATTERNS = [
    "svc.cluster.local",
    "conjur",
    "epv",
    "pvwa",
    "cybark",
]

CONNECT_TIMEOUT        = 4
HTTP_TIMEOUT           = 8
DNS_TIMEOUT            = 4
THREAD_COUNT           = 12
JITTER_MIN_DEFAULT     = 0.15
JITTER_MAX_DEFAULT     = 0.8
SCREENSHOT_TIMEOUT     = 15_000    # ms 

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/122.0.0.0 Safari/537.36"
)

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

TECH_HEADERS = [
    "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
    "x-generator", "via", "x-drupal-cache", "x-varnish",
    "x-confluence-request-time", "x-arequestid",
    "x-jenkins", "x-hudson",
]

# 28 body/cookie signatures 
BODY_SIGNATURES: List[Tuple[str, List[str]]] = [
    ("CyberArk PVWA",    ["CyberArk", "PVWA", "pvwa", "PasswordVault"]),
    ("Cisco ISE",        ["Cisco Identity Services Engine", "ciscoISE", "com.cisco.ise"]),
    ("Cisco AnyConnect", ["AnyConnect", "webvpn", "sslvpn"]),
    ("Fortinet VPN",     ["FortiGate", "fortinet", "SSL-VPN"]),
    ("Jenkins",          ["Dashboard [Jenkins]", "executorCount", "jenkins.js"]),
    ("Grafana",          ["Grafana", "grafana_session", "grafana/public"]),
    ("Kibana",           ["kbn-version", "Kibana", "kbn-build-number"]),
    ("Prometheus",       ["Prometheus", "prometheus_", "/metrics"]),
    ("Elasticsearch",    ['"cluster_name"', "You Know, for Search"]),
    ("RabbitMQ",         ["RabbitMQ Management", "rabbitmq_management"]),
    ("Confluence",       ["ajs-context-path", "com-atlassian-confluence"]),
    ("Jira",             ["jira-frontend", "atlassian.net/jira"]),
    ("GitLab",           ["gl-accessibility", "gitlab-ce", "GitLab"]),
    ("Swagger UI",       ["swagger-ui", "swagger.json"]),
    ("Kubernetes",       ["kubernetes", "k8s.io"]),
    ("Spring Boot",      ["Whitelabel Error Page", "spring.profiles", "actuator"]),
    ("Tomcat",           ["Apache Tomcat", "Manager App"]),
    ("WordPress",        ["wp-content/", "wp-includes/", "wp-json"]),
    ("SharePoint",       ["/_layouts/", "MSOLayout"]),
    ("Django",           ["csrfmiddlewaretoken", "__admin_media_prefix__"]),
    ("Laravel",          ["laravel_session", "XSRF-TOKEN"]),
    ("ASP.NET",          ["__VIEWSTATE", "WebResource.axd"]),
    ("IIS",              ["Microsoft-IIS", "iisstart"]),
    ("Salesforce",       ["salesforce", "force.com", "lightning.force"]),
    ("Okta",             ["OktaSignIn", "okta-signin"]),
    ("Ping Identity",    ["pingfederate", "PingFederate"]),
    ("Netscaler/ADC",    ["NetScaler", "Citrix Gateway", "CitrixAGBasic"]),
    ("F5 BIG-IP",        ["BigIP", "BIG-IP", "F5 Networks"]),
]

COOKIE_SIGNATURES: Dict[str, List[str]] = {
    "ASP.NET":   ["ASP.NET_SessionId", ".ASPXAUTH"],
    "PHP":       ["PHPSESSID"],
    "Java/JEE":  ["JSESSIONID"],
    "Laravel":   ["laravel_session", "XSRF-TOKEN"],
    "Django":    ["csrftoken", "sessionid"],
    "Rails":     ["_session_id"],
    "WordPress": ["wordpress_logged_in", "wp-settings-1"],
    "Jira":      ["atlassian.xsrf.token"],
    "CyberArk":  ["CyberArkLogonResult", "PVWA"],
    "Okta":      ["okta-oauth-nonce", "oktaStateToken"],
}

TAKEOVER_FINGERPRINTS: List[Tuple[str, str, str]] = [
    ("github.io",             "There isn't a GitHub Pages site here",      "GitHub Pages"),
    ("s3.amazonaws.com",      "NoSuchBucket",                              "AWS S3"),
    ("s3-website",            "NoSuchBucket",                              "AWS S3 Website"),
    ("amazonaws.com",         "NoSuchBucket",                              "AWS S3 (generic)"),
    ("azurewebsites.net",     "404 Web Site not found",                    "Azure Web Apps"),
    ("azurewebsites.net",     "Error 404 - Web app not found",             "Azure Web Apps"),
    ("cloudapp.azure.com",    "",                                          "Azure CloudApp"),
    ("azureedge.net",         "",                                          "Azure CDN"),
    ("trafficmanager.net",    "",                                          "Azure Traffic Manager"),
    ("blob.core.windows.net", "BlobNotFound",                              "Azure Blob"),
    ("herokuapp.com",         "No such app",                               "Heroku"),
    ("herokuapp.com",         "There's nothing here, yet",                 "Heroku"),
    ("netlify.app",           "Not Found",                                 "Netlify"),
    ("netlify.com",           "Not Found",                                 "Netlify"),
    ("vercel.app",            "The deployment could not be found",         "Vercel"),
    ("now.sh",                "The deployment could not be found",         "Vercel (now.sh)"),
    ("pages.dev",             "",                                          "Cloudflare Pages"),
    ("myshopify.com",         "Sorry, this shop is currently unavailable", "Shopify"),
    ("fastly.net",            "Fastly error: unknown domain",              "Fastly"),
    ("fastlylb.net",          "Fastly error: unknown domain",              "Fastly LB"),
    ("pantheonsite.io",       "The gods are wise, but do not know",        "Pantheon"),
    ("wpengine.com",          "The site you were looking for",             "WPEngine"),
    ("ghost.io",              "Used here",                                 "Ghost.io"),
    ("surge.sh",              "project not found",                         "Surge"),
    ("bitbucket.io",          "Repository not found",                      "Bitbucket"),
    ("zendesk.com",           "Help Center Closed",                        "Zendesk"),
    ("statuspage.io",         "is not registered with StatusPage",         "StatusPage"),
    ("uservoice.com",         "This UserVoice subdomain is currently available", "UserVoice"),
    ("intercom.io",           "This page is reserved for artistic",        "Intercom"),
    ("freshdesk.com",         "There is no helpdesk here",                 "Freshdesk"),
    ("unbounce.com",          "The requested URL was not found",           "Unbounce"),
    ("readme.io",             "Project doesnt exist",                      "Readme.io"),
    ("webflow.io",            "The page you are looking for doesn't exist","Webflow"),
    ("squarespace.com",       "No Such Account",                           "Squarespace"),
]


# ══════════════════════════════════════════════════════════════════════════════
# RISK SCORING
# ══════════════════════════════════════════════════════════════════════════════

RISK_WEIGHTS = {
    "critical_pattern_match":    40,
    "high_risk_keyword":          8,
    "port_open_nonstandard":     10,
    "port_open_sensitive":       20,
    "db_port_open":              25,
    "ssh_ftp_open":               8,
    "http_200_on_sensitive":     15,
    "cert_expired":              15,
    "cert_expiring_30d":         10,
    "cert_expiring_90d":          5,
    "cert_self_signed":          12,
    "ssl_error":                 10,
    "tls_san_reveals_hostname":   5,
    "no_hsts":                    5,
    "no_csp":                     3,
    "no_x_frame":                 3,
    "server_banner_verbose":      5,
    "powered_by_exposed":         5,
    "tech_fingerprint_critical":  8,
    "subdomain_takeover_risk":   35,
    "phase1_dns_ok_http_timeout": 3,
    "phase1_ssl_error":           8,
    "new_subdomain_discovered":   5,
}

SENSITIVE_PORTS = {6443, 10250, 2376, 9200, 9300, 9090, 15672, 8161, 4848, 5601}
DB_PORTS        = {3306, 5432, 1433}
INFRA_PORTS     = {22, 21}
CRITICAL_TECH   = {
    "CyberArk PVWA", "Cisco ISE", "Cisco AnyConnect",
    "Kubernetes", "Elasticsearch", "Jenkins", "Grafana", "Prometheus",
}

EMPTY_ROW: Dict = {
    "open_ports": "", "open_port_details": "",
    "tls_cn": "", "tls_issuer": "", "tls_expiry": "", "tls_days_left": "",
    "tls_expired": "", "tls_self_signed": "", "tls_sans": "",
    "tls_san_internal": "", "tls_error": "",
    "server_banner": "", "powered_by": "", "missing_security_headers": "",
    "hsts": "", "csp": "",
    "detected_tech": "", "cookie_tech": "", "js_libs": "", "meta_generator": "",
    "screenshot_path": "",
    "cname_chain": "", "takeover_risk": False, "takeover_provider": "",
    "takeover_evidence": "",
    "new_subs_count": 0, "new_subs": "",
    "shodan_ports": "", "shodan_vulns": "", "shodan_banners": "", "shodan_org": "",
}
