import sys
from analyzer import PhishingAnalyzer


def print_report(report: dict):
    print("\n" + "=" * 65)
    print(f"INPUT URL  : {report['input_url']}")
    print(f"FINAL URL  : {report['final_url']}")
    print(f"RISK SCORE : {report['risk_score']} / 100")
    print(f"VERDICT    : {report['verdict']}")
    print("=" * 65)

    for layer_name, items in report["layers"].items():
        title = layer_name.replace("_", " ").upper()
        print(f"\n[{title}]")
        if not items:
            print("  - No anomalies detected.")
        else:
            for item in items:
                print(f"  - {item}")
    print("\n")


if __name__ == "__main__":
    analyzer = PhishingAnalyzer()
    if len(sys.argv) > 1:
        url = sys.argv[1]
    else:
        url = input("Enter URL to analyze: ").strip()

    if url:
        result = analyzer.analyze(url)
        print_report(result)