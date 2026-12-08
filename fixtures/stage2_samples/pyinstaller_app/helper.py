def scale_value(value: int) -> int:
    return (value * 3) + 5


def format_summary(label: str, value: int) -> str:
    return f"{label}:{scale_value(value)}"
