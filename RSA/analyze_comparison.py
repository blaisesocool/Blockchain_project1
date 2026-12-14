"""Plot RSA/DES benchmark results and generate a LaTeX analysis.

Run from the repository root:
    python3 RSA/analyze_comparison.py

Optional arguments:
    python3 RSA/analyze_comparison.py path/to/results.csv --output-dir report

Requires matplotlib (for example: python3 -m pip install matplotlib).
"""

import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def load_rows(csv_path: Path) -> list[dict[str, float]]:
    with csv_path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        required = {
            "exp",
            "message_bytes",
            "custom_rsa_median_seconds",
            "custom_rsa_ciphertext_bytes",
            "openssl_rsa_median_seconds",
            "openssl_rsa_ciphertext_bytes",
            "des_median_seconds",
            "des_ciphertext_bytes",
        }
        missing = required.difference(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{csv_path} is missing CSV columns: {', '.join(sorted(missing))}")
        rows = [{key: float(value) for key, value in row.items()} for row in reader]
    if not rows:
        raise ValueError(f"{csv_path} contains no benchmark results")
    return rows


def plot_pair(rows: list[dict[str, float]], output: Path,
              left_time: str, left_size: str, left_label: str,
              right_time: str, right_size: str, right_label: str,
              title: str) -> None:
    message_sizes = [row["message_bytes"] for row in rows]
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))

    axes[0].plot(
        message_sizes,
        [row[left_time] * 1000 for row in rows],
        "o-",
        label=left_label,
    )
    axes[0].plot(
        message_sizes,
        [row[right_time] * 1000 for row in rows],
        "s--",
        label=right_label,
    )
    axes[0].set(
        xscale="log",
        yscale="log",
        xlabel="Message size (bytes)",
        ylabel="Median encryption time (ms)",
        title="Encryption time",
    )
    axes[0].set_xscale("log", base=2)
    axes[0].grid(True, which="both", alpha=0.3)
    axes[0].legend()

    axes[1].plot(
        message_sizes,
        [row[left_size] for row in rows],
        "o-",
        label=left_label,
    )
    axes[1].plot(
        message_sizes,
        [row[right_size] for row in rows],
        "s--",
        label=right_label,
    )
    axes[1].plot(message_sizes, message_sizes, "k:", label="Plaintext size")
    axes[1].set(
        xscale="log",
        yscale="log",
        xlabel="Message size (bytes)",
        ylabel="Ciphertext size (bytes)",
        title="Binary ciphertext size",
    )
    axes[1].set_xscale("log", base=2)
    axes[1].grid(True, which="both", alpha=0.3)
    axes[1].legend()

    fig.suptitle(title)
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)
    print(f"Saved graph: {output}")


def latex_number(value: float) -> str:
    return f"{value:,.0f}".replace(",", r"\,")


def make_report(rows: list[dict[str, float]], des_graph: str,
                library_graph: str) -> str:
    first, last = rows[0], rows[-1]
    des_time_ratio = last["custom_rsa_median_seconds"] / last["des_median_seconds"]
    library_time_ratio = (
        last["openssl_rsa_median_seconds"] / last["custom_rsa_median_seconds"]
    )
    des_size_ratio = (
        last["custom_rsa_ciphertext_bytes"] / last["des_ciphertext_bytes"]
    )
    library_size_ratio = (
        last["openssl_rsa_ciphertext_bytes"]
        / last["custom_rsa_ciphertext_bytes"]
    )
    des_first_ratio = (
        first["custom_rsa_median_seconds"] / first["des_median_seconds"]
    )

    return rf"""\documentclass{{article}}
\usepackage{{graphicx}}
\usepackage[margin=1in]{{geometry}}
\begin{{document}}

\section{{7. Compare the performance of your RSA implementation with the performance of your DES implementation for varying message sizes. Observe performance in terms of the processing time required for encryption as well as the size of the ciphertext. Analyze the results.}}

Figure~\ref{{fig:custom-rsa-des}} compares median encryption times and binary ciphertext sizes from {latex_number(first['message_bytes'])} to {latex_number(last['message_bytes'])} bytes. For the largest message, custom RSA takes {last['custom_rsa_median_seconds']:.3f} seconds and DES takes {last['des_median_seconds']:.3f} seconds; the RSA/DES time ratio is {des_time_ratio:.2f}. At the smallest size, their measured times are close (ratio {des_first_ratio:.2f}). Both times increase approximately linearly with message size because each implementation processes a fixed-size block repeatedly.

Ciphertext expansion distinguishes the algorithms more clearly. The custom RSA implementation encrypts at most 100 plaintext bytes into one 1024-bit (128-byte) ciphertext block, so its ciphertext is about 1.28 times the message size. DES emits one 8-byte block per 8 plaintext bytes, so its ciphertext size equals the message size for these inputs. At {latex_number(last['message_bytes'])} bytes, RSA produces {latex_number(last['custom_rsa_ciphertext_bytes'])} bytes, compared with {latex_number(last['des_ciphertext_bytes'])} bytes for DES. The timings are specific to these educational implementations; DES here is not a hardware-accelerated or production cryptographic library.

\begin{{figure}}[htbp]
  \centering
  \includegraphics[width=\textwidth]{{{des_graph}}}
  \caption{{Custom RSA versus custom DES: encryption time and binary ciphertext size.}}
  \label{{fig:custom-rsa-des}}
\end{{figure}}

\section{{8. Use an existing library implementation of RSA to encrypt, decrypt, and sign messages.}}

Figure~\ref{{fig:custom-rsa-library}} compares the project RSA implementation with OpenSSL RSA. At {latex_number(last['message_bytes'])} bytes, OpenSSL encryption takes {last['openssl_rsa_median_seconds']:.3f} seconds, compared with {last['custom_rsa_median_seconds']:.3f} seconds for custom RSA (a ratio of {library_time_ratio:.2f}). OpenSSL ciphertext is {latex_number(last['openssl_rsa_ciphertext_bytes'])} bytes, versus {latex_number(last['custom_rsa_ciphertext_bytes'])} bytes for the custom implementation; the {library_size_ratio:.2f} size ratio follows from the different modulus sizes (2048 bits versus 1024 bits), as both implementations use 100-byte plaintext chunks in this benchmark.

This is not a like-for-like security or implementation comparison: the custom code uses raw, unpadded 1024-bit RSA, while the library uses 2048-bit RSA with OAEP and SHA-256. The benchmark also exercises OpenSSL decryption on a sample and RSA-PSS signing and verification, confirming those library operations work; these are correctness checks rather than timings in the plotted graph. In real applications, RSA should normally protect a short symmetric key, not encrypt bulk messages directly.

\begin{{figure}}[htbp]
  \centering
  \includegraphics[width=\textwidth]{{{library_graph}}}
  \caption{{Custom RSA versus OpenSSL RSA: encryption time and binary ciphertext size.}}
  \label{{fig:custom-rsa-library}}
\end{{figure}}

\end{{document}}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "csv",
        nargs="?",
        type=Path,
        default=Path("RSA/rsa_des_comparison.csv"),
        help="benchmark CSV (default: RSA/rsa_des_comparison.csv)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="directory for graph images and the LaTeX report (defaults to the CSV directory)",
    )
    args = parser.parse_args()

    rows = load_rows(args.csv)
    output_dir = args.output_dir or args.csv.parent
    output_dir.mkdir(parents=True, exist_ok=True)
    des_graph = output_dir / "custom_rsa_vs_des.png"
    library_graph = output_dir / "custom_rsa_vs_openssl.png"

    plot_pair(
        rows,
        des_graph,
        "custom_rsa_median_seconds",
        "custom_rsa_ciphertext_bytes",
        "Custom RSA (1024-bit)",
        "des_median_seconds",
        "des_ciphertext_bytes",
        "Custom DES",
        "Custom RSA versus custom DES",
    )
    plot_pair(
        rows,
        library_graph,
        "custom_rsa_median_seconds",
        "custom_rsa_ciphertext_bytes",
        "Custom RSA (1024-bit)",
        "openssl_rsa_median_seconds",
        "openssl_rsa_ciphertext_bytes",
        "OpenSSL RSA (2048-bit)",
        "Custom RSA versus OpenSSL RSA",
    )

    report_path = output_dir / "comparison_analysis.tex"
    report_path.write_text(
        make_report(rows, des_graph.name, library_graph.name),
        encoding="utf-8",
    )
    print(f"Saved LaTeX analysis: {report_path}")


if __name__ == "__main__":
    main()
