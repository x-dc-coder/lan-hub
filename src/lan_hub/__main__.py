"""允许通过 `python -m lan_hub` 直接调用 CLI 入口。"""

from __future__ import annotations

from lan_hub import main

if __name__ == "__main__":
    raise SystemExit(main())
