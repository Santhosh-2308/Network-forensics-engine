import json


def export_json(data: dict, output_file: str) -> None:
    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)