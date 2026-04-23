import csv


def export_csv(records: list[dict], output_file: str) -> None:
    if not records:
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            f.write("")
        return

    fieldnames = sorted({key for record in records for key in record.keys()})

    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for record in records:
            writer.writerow(record)
