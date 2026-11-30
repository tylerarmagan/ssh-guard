import sys
from database import init_database
from firewall import unblock_ip

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python unblock.py <IP address>")
        sys.exit(1)
    init_database()
    success, message = unblock_ip(sys.argv[1])
    print(message)
    sys.exit(0 if success else 1)
