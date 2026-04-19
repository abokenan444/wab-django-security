# WAB Django Security

Django middleware and utilities for **WAB (Web Agent Bridge)** — protect your Django app from malicious URLs and phishing attacks.

## Install

```bash
pip install wab-sdk django
```

## Setup

```python
# settings.py
MIDDLEWARE = [
    'wab_security.middleware.WABShieldMiddleware',
    # ... other middleware
]
WAB_API_KEY = os.environ.get('WAB_API_KEY')
# Get your key at: https://www.webagentbridge.com/workspace
```

## Get Your Free API Key

👉 [https://www.webagentbridge.com/workspace](https://www.webagentbridge.com/workspace)

---
Powered by [WAB — Web Agent Bridge](https://www.webagentbridge.com)
