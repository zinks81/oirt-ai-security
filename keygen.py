"""Create a fresh pseudonymization key without printing it."""
import argparse
import os
import secrets


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output')
    a = p.parse_args()
    try:
        fd = os.open(a.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as out:
            out.write(secrets.token_bytes(32))
    except OSError:
        p.exit(1, 'Key creation failed: choose a new file in a restricted directory.\n')


if __name__ == '__main__':
    main()
