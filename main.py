import argparse
import json
from pathlib import Path

from parser import parse_nmap_xml


def main():
    cli = argparse.ArgumentParser(description="NetScope XML prototype")
    cli.add_argument(
        "--xml",
        default="sample_scan.xml",
        help="Path to an existing Nmap XML file",
    )
    args = cli.parse_args()

    xml_path = Path(args.xml)

    if not xml_path.is_file():
        raise SystemExit(f"XML file not found: {xml_path}")

    xml_text = xml_path.read_text(encoding="utf-8")
    results = parse_nmap_xml(xml_text)

    print(json.dumps(results, indent=2))

    output_path = Path("scan_results.json")
    output_path.write_text(
        json.dumps(results, indent=2),
        encoding="utf-8",
    )
    print(f"\nSaved results to {output_path.resolve()}")


if __name__ == "__main__":
    main()