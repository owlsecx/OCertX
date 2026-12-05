from .cli import main
from .ui import color, C, clear, DEV, SITE
import sys

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        clear()
        print(color(f"\n  [!] OCert interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW))
        sys.exit(0)
