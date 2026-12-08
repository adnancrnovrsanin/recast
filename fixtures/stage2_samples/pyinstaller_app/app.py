import sys

from helper import format_summary


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    value = int(args[0]) if args else 7
    print(format_summary("sample", value))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
