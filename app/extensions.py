from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

# adds a secret token to every form so other sites cannot submit
csrf = CSRFProtect() 
# stricter per-route limits
limiter = Limiter(key_func=get_remote_address, default_limits=["600 per minute"])
