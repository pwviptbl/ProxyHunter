"""
Assinaturas estáticas usadas pelo scanner passivo de vulnerabilidades.
"""

SQL_INJECTION_PATTERNS = [
    # MySQL errors
    r"(?i)sql\s+syntax",
    r"(?i)mysql_fetch",
    r"(?i)mysql_num_rows",
    r"(?i)mysql_query",
    r"(?i)mysql_error",
    r"(?i)warning.*mysql",
    r"(?i)you\s+have\s+an\s+error\s+in\s+your\s+sql\s+syntax",
    r"(?i)supplied\s+argument\s+is\s+not\s+a\s+valid\s+mysql",

    # PostgreSQL errors
    r"(?i)postgresql.*error",
    r"(?i)pg_query\(\)",
    r"(?i)pg_exec\(\)",
    r"(?i)unterminated\s+quoted\s+string",
    r"(?i)pg::syntaxerror",

    # MSSQL errors
    r"(?i)microsoft\s+sql\s+server",
    r"(?i)odbc\s+(microsoft|sql\s+server|driver)",
    r"(?i)unclosed\s+quotation\s+mark",
    r"(?i)quoted\s+string\s+not\s+properly\s+terminated",
    r"(?i)incorrect\s+syntax\s+near",
    r"(?i)\[sql\s+server\]",
    r"(?i)mssql_query",

    # Oracle errors
    r"(?i)ora-\d{5}",
    r"(?i)oracle.*error",
    r"(?i)oracle.*driver",
    r"(?i)warning.*oci_",
    r"(?i)warning.*ora_",

    # SQLite errors
    r"(?i)sqlite.*error",
    r"(?i)sqlite3::SQLException",
    r"(?i)warning.*sqlite",
    r"(?i)SQLITE_ERROR",

    # DB2 errors
    r"(?i)db2.*error",
    r"(?i)ibm.*driver",
    r"(?i)SQL\d{4}N",

    # Informix errors
    r"(?i)informix",
    r"(?i)ISAM\s+error",

    # Sybase errors
    r"(?i)sybase",
    r"(?i)warning.*sybase",

    # Generic SQL errors
    r"(?i)jdbc.*exception",
    r"(?i)sql\s+error",
    r"(?i)database\s+error",
    r"(?i)warning.*mysql_",
    r"(?i)valid\s+mysql\s+result",
    r"(?i)sqlstate\[\d+\]",
    r"(?i)syntax\s+error.*near",
    r"(?i)unexpected\s+end\s+of\s+sql\s+command",
    r"(?i)division\s+by\s+zero",
    r"(?i)invalid\s+query",
    r"(?i)sql\s+command\s+not\s+properly\s+ended",
    r"(?i)query\s+failed",
    r"(?i)error\s+in\s+your\s+sql",
]

XSS_REFLECTION_PATTERNS = [
    # Script tags
    r'<script[^>]*>.*?</script>',
    r'<script[^>]*>',
    r'</script>',

    # JavaScript protocols
    r'javascript:',
    r'jAvAsCrIpT:',
    r'javas\s*cript:',

    # Event handlers
    r'onerror\s*=',
    r'onload\s*=',
    r'onclick\s*=',
    r'onmouseover\s*=',
    r'onmouseout\s*=',
    r'onfocus\s*=',
    r'onblur\s*=',
    r'onchange\s*=',
    r'onsubmit\s*=',
    r'onkeydown\s*=',
    r'onkeyup\s*=',
    r'onkeypress\s*=',
    r'ondblclick\s*=',
    r'oncontextmenu\s*=',
    r'oninput\s*=',
    r'onbegin\s*=',
    r'onstart\s*=',
    r'ontoggle\s*=',

    # HTML tags
    r'<iframe[^>]*>',
    r'<object[^>]*>',
    r'<embed[^>]*>',
    r'<img[^>]*>',
    r'<svg[^>]*>',
    r'<body[^>]*>',
    r'<input[^>]*>',
    r'<form[^>]*>',
    r'<video[^>]*>',
    r'<audio[^>]*>',
    r'<link[^>]*>',
    r'<meta[^>]*>',
    r'<style[^>]*>',

    # Data URIs
    r'data:text/html',
    r'data:text/javascript',
    r'data:application/javascript',

    # AngularJS
    r'\{\{.*constructor.*\}\}',
    r'\{\{.*alert.*\}\}',
    r'\{\{.*eval.*\}\}',

    # VBScript (IE)
    r'vbscript:',
    r'<script[^>]*language\s*=\s*["\']?vbscript',

    # Expression (IE)
    r'expression\s*\(',
    r'style\s*=\s*["\'][^"\']*expression',

    # Import
    r'@import',

    # Special identifiers for testing
    r'<xss>',
    r'activescanner',
]

PATH_TRAVERSAL_PATTERNS = [
    # Basic path traversal patterns
    r'\.\./.*\.\./.*\.\.',  # Multiple ../
    r'\.\.[\\/]',

    # Linux/Unix specific
    r'[\\/]etc[\\/]passwd',
    r'[\\/]etc[\\/]shadow',
    r'[\\/]etc[\\/]hosts',
    r'[\\/]proc[\\/]self[\\/]environ',
    r'[\\/]proc[\\/]version',
    r'[\\/]proc[\\/]cmdline',
    r'[\\/]home[\\/]',
    r'[\\/]root[\\/]',
    r'[\\/]var[\\/]log',
    r'[\\/]var[\\/]www',

    # Windows specific
    r'[\\/]windows[\\/]win\.ini',
    r'[\\/]winnt[\\/]win\.ini',
    r'[\\/]boot\.ini',
    r'[\\/]windows[\\/]system32',
    r'[\\/]windows[\\/]system\.ini',
    r'C:\\\\windows',
    r'C:\\\\winnt',
    r'C:\\\\boot\.ini',

    # URL encoded variants - Single encoding
    r'%2e%2e%2f',  # ../
    r'%2e%2e[\\/]',
    r'%2e%2e%5c',  # ..\
    r'\.\.%2f',
    r'\.\.%5c',

    # URL encoded variants - Double encoding
    r'%252e%252e%252f',
    r'%252e%252e%255c',

    # UTF-8 encoding
    r'%c0%ae%c0%ae%c0%af',
    r'%e0%80%ae%e0%80%ae%e0%80%af',

    # Dot variations
    r'\.\.\.[\\/]',
    r'\.\.\.\.[\\/]',
    r'\.\.\.\.\.[\\/]',

    # Filter bypass
    r'\.\.;[\\/]',
    r'\.\.\x00[\\/]',
    r'\.\.[\\/]\.\.[\\/]\.\.[\\/]',

    # Backslash variations
    r'\.\.\\\\',
    r'\\\\\.\.\\\\',

    # Multiple encodings mixed
    r'\.\.%5c',
    r'%2e%2e\\\\',

    # Specific file access patterns
    r'file:///',
    r'file:\\\\\\\\',

    # Null byte injection
    r'\.\.%00',
    r'%00\.\.[\\/]',
]

SENSITIVE_INFO_PATTERNS = [
    # Passwords and keys
    (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^"\'\s<>]{3,})', 'Senha em texto claro'),
    (r'(?i)api[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{10,})', 'API Key exposta'),
    (r'(?i)secret[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{10,})', 'Secret Key exposta'),
    (r'(?i)access[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{10,})', 'Access Key exposta'),
    (r'(?i)client[_-]?secret\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{10,})', 'Client Secret exposto'),

    # Tokens
    (r'(?i)token\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{20,})', 'Token exposto'),
    (r'(?i)auth[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{20,})', 'Auth Token exposto'),
    (r'(?i)session[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{20,})', 'Session Token exposto'),
    (r'(?i)csrf[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{20,})', 'CSRF Token exposto'),
    (r'(?i)jwt\s*[:=]\s*["\']?(eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+)', 'JWT Token exposto'),

    # Authorization headers
    (r'(?i)authorization:\s*bearer\s+([a-zA-Z0-9_\-\.]{20,})', 'Bearer Token exposto'),
    (r'(?i)authorization:\s*basic\s+([a-zA-Z0-9+/=]{20,})', 'Basic Auth exposto'),

    # AWS credentials
    (r'(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*["\']?(AKIA[A-Z0-9]{16})', 'AWS Access Key'),
    (r'(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9/+=]{40})', 'AWS Secret Key'),
    (r'(?i)aws[_-]?session[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9/+=]{100,})', 'AWS Session Token'),

    # Google Cloud
    (r'(?i)google[_-]?api[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{39})', 'Google API Key'),
    (r'(?i)gcp[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{39})', 'GCP Key'),

    # Azure
    (r'(?i)azure[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{32,})', 'Azure Key'),

    # GitHub
    (r'(?i)github[_-]?token\s*[:=]\s*["\']?(ghp_[a-zA-Z0-9]{36})', 'GitHub Personal Access Token'),
    (r'(?i)github[_-]?app[_-]?token\s*[:=]\s*["\']?(ghs_[a-zA-Z0-9]{36})', 'GitHub App Token'),
    (r'(?i)github[_-]?oauth\s*[:=]\s*["\']?(gho_[a-zA-Z0-9]{36})', 'GitHub OAuth Token'),

    # GitLab
    (r'(?i)gitlab[_-]?token\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})', 'GitLab Token'),

    # Slack
    (r'(?i)slack[_-]?token\s*[:=]\s*["\']?(xox[a-zA-Z]-[a-zA-Z0-9-]{10,})', 'Slack Token'),
    (r'(?i)slack[_-]?webhook\s*[:=]\s*["\']?(https://hooks\.slack\.com/services/[A-Z0-9/]+)', 'Slack Webhook'),

    # Stripe
    (r'(?i)stripe[_-]?key\s*[:=]\s*["\']?(sk_live_[a-zA-Z0-9]{24,})', 'Stripe Live Key'),
    (r'(?i)stripe[_-]?test\s*[:=]\s*["\']?(sk_test_[a-zA-Z0-9]{24,})', 'Stripe Test Key'),

    # Private keys
    (r'(?i)private[_-]?key', 'Chave Privada mencionada'),
    (r'-----BEGIN\s+(RSA|OPENSSH|EC|PGP|DSA)?\s*PRIVATE\s+KEY-----', 'Chave Privada'),
    (r'-----BEGIN\s+PRIVATE\s+KEY-----', 'Chave Privada'),

    # Connection strings
    (r'(?i)connection[_-]?string\s*[:=]', 'Connection String'),
    (r'(?i)database[_-]?url\s*[:=]', 'Database URL'),
    (r'(?i)mongodb://[^"\'\s]+', 'MongoDB Connection String'),
    (r'(?i)mysql://[^"\'\s]+', 'MySQL Connection String'),
    (r'(?i)postgresql://[^"\'\s]+', 'PostgreSQL Connection String'),
    (r'(?i)postgres://[^"\'\s]+', 'PostgreSQL Connection String'),
    (r'(?i)redis://[^"\'\s]+', 'Redis Connection String'),

    # Email addresses
    (r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', 'Endereço de e-mail'),

    # IP addresses
    (r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', 'Endereço IP'),

    # Credit cards
    (r'(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9][0-9])[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35\d{3})\d{11})', 'Número de Cartão de Crédito'),

    # Social Security Numbers (US)
    (r'\b\d{3}-\d{2}-\d{4}\b', 'Possível SSN (US)'),

    # Encryption keys patterns
    (r'(?i)encryption[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9+/=]{16,})', 'Encryption Key'),
    (r'(?i)cipher[_-]?key\s*[:=]\s*["\']?([a-zA-Z0-9+/=]{16,})', 'Cipher Key'),

    # Twilio
    (r'(?i)twilio[_-]?auth\s*[:=]\s*["\']?([a-z0-9]{32})', 'Twilio Auth Token'),

    # SendGrid
    (r'(?i)sendgrid[_-]?key\s*[:=]\s*["\']?(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})', 'SendGrid API Key'),

    # Heroku
    (r'(?i)heroku[_-]?key\s*[:=]\s*["\']?([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})', 'Heroku API Key'),

    # MailChimp
    (r'(?i)mailchimp[_-]?key\s*[:=]\s*["\']?([a-f0-9]{32}-us[0-9]{1,2})', 'MailChimp API Key'),

    # PayPal
    (r'(?i)paypal[_-]?token\s*[:=]\s*["\']?(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})', 'PayPal Token'),

    # Firebase
    (r'(?i)firebase[_-]?api\s*[:=]\s*["\']?(AIza[a-zA-Z0-9_-]{35})', 'Firebase API Key'),

    # NPM token
    (r'(?i)npm[_-]?token\s*[:=]\s*["\']?([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})', 'NPM Token'),
]

CVE_PATTERNS = [
    # Apache vulnerabilities
    (r'Apache/2\.4\.49', 'CVE-2021-41773 - Path Traversal Apache 2.4.49'),
    (r'Apache/2\.4\.50', 'CVE-2021-42013 - Path Traversal Apache 2.4.50'),
    (r'Apache/2\.4\.[0-4][0-9]', 'Apache 2.4.x - Verificar CVEs conhecidas'),
    (r'Apache/2\.2\.', 'Apache 2.2.x (EOL) - Verificar CVEs conhecidas'),
    (r'Apache/1\.', 'Apache 1.x (EOL) - Múltiplas vulnerabilidades'),

    # Log4j vulnerabilities
    (r'(?i)log4j.*2\.(0|1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16)', 'Possível Log4Shell (CVE-2021-44228)'),
    (r'(?i)log4j-core.*2\.(0|1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16)', 'Possível Log4Shell (CVE-2021-44228)'),

    # Struts vulnerabilities
    (r'(?i)struts.*2\.[0-5]\.', 'Apache Struts 2.x - Verificar CVEs (incluindo S2-045, S2-046)'),
    (r'(?i)struts', 'Apache Struts - Verificar CVEs conhecidas'),

    # Spring vulnerabilities
    (r'(?i)spring.*framework.*[45]\.', 'Spring Framework - Verificar Spring4Shell (CVE-2022-22965)'),
    (r'(?i)spring.*framework.*3\.', 'Spring Framework 3.x - Verificar CVEs conhecidas'),
    (r'(?i)spring.*boot.*[12]\.', 'Spring Boot - Verificar CVEs conhecidas'),

    # PHP vulnerabilities
    (r'(?i)php/[45]\.', 'PHP 4.x/5.x - Verificar CVEs conhecidas'),
    (r'(?i)php/7\.[0-2]\.', 'PHP 7.0-7.2 - Verificar CVEs conhecidas'),
    (r'(?i)phpMyAdmin/[234]\.', 'phpMyAdmin - Verificar CVEs conhecidas'),

    # WordPress vulnerabilities
    (r'(?i)WordPress/[345]\.', 'WordPress - Verificar vulnerabilidades conhecidas'),
    (r'(?i)wp-content', 'WordPress detectado - Verificar plugins vulneráveis'),

    # Drupal vulnerabilities
    (r'(?i)Drupal\s+[78]\.', 'Drupal - Verificar Drupalgeddon'),
    (r'(?i)Drupal\s+[6]\.', 'Drupal 6.x (EOL) - Múltiplas vulnerabilidades'),

    # Joomla vulnerabilities
    (r'(?i)Joomla\s+[123]\.', 'Joomla - Verificar CVEs conhecidas'),

    # jQuery vulnerabilities
    (r'(?i)jQuery\s+(1\.|2\.|3\.[0-4])', 'jQuery versão antiga - XSS vulnerabilities'),
    (r'(?i)jquery-1\.[0-8]', 'jQuery 1.x antiga - Múltiplas vulnerabilidades'),

    # Node.js vulnerabilities
    (r'(?i)Node\.js/[0-9]\.[0-9]\.', 'Node.js - Verificar versão para CVEs'),
    (r'(?i)Express/[34]\.', 'Express.js - Verificar CVEs conhecidas'),

    # Tomcat vulnerabilities
    (r'(?i)Apache-Coyote/1\.1', 'Apache Tomcat - Verificar CVEs'),
    (r'(?i)Tomcat/[6789]\.', 'Apache Tomcat - Verificar CVEs conhecidas'),

    # Nginx vulnerabilities
    (r'(?i)nginx/1\.[0-9]\.', 'Nginx - Verificar CVEs conhecidas'),
    (r'(?i)nginx/0\.', 'Nginx versão antiga - Múltiplas vulnerabilidades'),

    # IIS vulnerabilities
    (r'(?i)Microsoft-IIS/[6789]\.', 'IIS - Verificar CVEs conhecidas'),
    (r'(?i)Microsoft-IIS/10\.', 'IIS 10 - Verificar CVEs conhecidas'),

    # ASP.NET vulnerabilities
    (r'(?i)ASP\.NET', 'ASP.NET - Verificar CVEs conhecidas'),
    (r'(?i)X-AspNet-Version:\s*[1-3]\.', 'ASP.NET versão antiga - Verificar CVEs'),

    # Jenkins vulnerabilities
    (r'(?i)Jenkins/[12]\.', 'Jenkins - Verificar CVEs conhecidas'),

    # ElasticSearch vulnerabilities
    (r'(?i)elasticsearch/[1-6]\.', 'ElasticSearch - Verificar CVEs conhecidas'),

    # MongoDB vulnerabilities
    (r'(?i)MongoDB/[23]\.', 'MongoDB - Verificar CVEs conhecidas'),

    # Redis vulnerabilities
    (r'(?i)Redis/[2-5]\.', 'Redis - Verificar CVEs conhecidas'),

    # OpenSSL vulnerabilities
    (r'(?i)OpenSSL/1\.0\.', 'OpenSSL 1.0.x - Heartbleed e outras vulnerabilidades'),
    (r'(?i)OpenSSL/0\.', 'OpenSSL 0.x - Múltiplas vulnerabilidades críticas'),

    # Django vulnerabilities
    (r'(?i)Django/[12]\.', 'Django - Verificar CVEs conhecidas'),

    # Rails vulnerabilities
    (r'(?i)Ruby on Rails/[34]\.', 'Ruby on Rails - Verificar CVEs conhecidas'),
    (r'(?i)Rails/[34]\.', 'Ruby on Rails - Verificar CVEs conhecidas'),

    # Flask vulnerabilities
    (r'(?i)Flask/0\.', 'Flask versão antiga - Verificar CVEs'),

    # Laravel vulnerabilities
    (r'(?i)Laravel/[45]\.', 'Laravel - Verificar CVEs conhecidas'),

    # Angular vulnerabilities
    (r'(?i)Angular/[1-9]\.', 'Angular - Verificar CVEs conhecidas'),

    # React vulnerabilities
    (r'(?i)React/1[0-5]\.', 'React versão antiga - Verificar CVEs'),

    # Vue.js vulnerabilities
    (r'(?i)Vue\.js/[12]\.', 'Vue.js - Verificar CVEs conhecidas'),

    # Microsoft Exchange vulnerabilities
    (r'(?i)Microsoft.*Exchange', 'Microsoft Exchange - Verificar ProxyShell, ProxyLogon'),

    # Confluence vulnerabilities
    (r'(?i)Confluence/[67]\.', 'Atlassian Confluence - Verificar CVEs conhecidas'),

    # JIRA vulnerabilities
    (r'(?i)JIRA/[67]\.', 'Atlassian JIRA - Verificar CVEs conhecidas'),

    # vBulletin vulnerabilities
    (r'(?i)vBulletin\s+[345]\.', 'vBulletin - Verificar CVEs conhecidas'),

    # Magento vulnerabilities
    (r'(?i)Magento/[12]\.', 'Magento - Verificar CVEs conhecidas'),

    # WebLogic vulnerabilities
    (r'(?i)WebLogic', 'Oracle WebLogic - Verificar CVEs de desserialização'),
]

CSRF_INDICATORS = [
    'csrf',
    'xsrf',
    '_token',
    'authenticity_token',
    'anti-forgery',
]
