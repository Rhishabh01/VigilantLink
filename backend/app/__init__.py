import asyncio
import sys

# Ensure the ProactorEventLoop is used on Windows for Playwright/Subprocess support
# Proactor is already default in Python 3.8+; avoid deprecated set_event_loop_policy in 3.14+
if sys.platform == 'win32' and sys.version_info < (3, 14):
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    except (AttributeError, DeprecationWarning):
        pass
