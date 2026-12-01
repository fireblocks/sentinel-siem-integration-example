"""Print the deliveries that the webhook receiver stored in capture mode.

Capture mode records a sanitized view of each delivery (header names, the shape of
the x-webhook-secret header, and the body) so you can see how Fireblocks signs and
shapes a delivery without the record holding the secret. Records are listed newest
first.

Reads STATE_ACCOUNT_URL (the Table Storage endpoint) and the optional
WEBHOOK_CAPTURE_TABLE (default fbcapture) from the environment, and signs in with
DefaultAzureCredential, so run `az login` first.

Usage:
    python tools/show_capture.py            # list the stored records
    python tools/show_capture.py --delete   # delete the capture table after a yes
"""

import argparse
import json
import os
import sys


def print_record(number: int, record: dict) -> None:
    print(f"=== Delivery {number}: received {record.get('received_utc', '?')} ===")
    print(f"Header names : {record.get('header_names', '')}")
    print(f"Content type : {record.get('content_type', '')}")
    print(f"Auth scheme  : {record.get('auth_scheme') or '(none)'}")
    print(f"Body bytes   : {record.get('body_bytes', '?')} (truncated: {record.get('body_truncated')})")
    print("Secret header:")
    try:
        print(json.dumps(json.loads(record.get("secret_header", "null")), indent=2))
    except ValueError:
        print(record.get("secret_header", ""))
    print(f"Body shape   : {record.get('body_shape', '')}")
    print("Body:")
    print(record.get("body", ""))
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--delete", action="store_true", help="delete the capture table")
    args = parser.parse_args()

    from azure.data.tables import TableServiceClient
    from azure.identity import DefaultAzureCredential

    account_url = os.environ.get("STATE_ACCOUNT_URL")
    if not account_url:
        sys.exit("Set STATE_ACCOUNT_URL to the Table Storage endpoint.")
    table_name = os.environ.get("WEBHOOK_CAPTURE_TABLE", "fbcapture") or "fbcapture"
    service = TableServiceClient(endpoint=account_url, credential=DefaultAzureCredential())

    if args.delete:
        if input(f"Delete table {table_name} and every stored capture? Type yes to confirm: ").strip() != "yes":
            sys.exit("Nothing was deleted.")
        service.delete_table(table_name)
        print(f"Deleted table {table_name}.")
        return

    from azure.core.exceptions import ResourceNotFoundError

    table = service.get_table_client(table_name)
    try:
        # Row keys sort newest first, so the query order is already the display order.
        records = list(table.query_entities("PartitionKey eq 'capture'"))
    except ResourceNotFoundError:
        sys.exit(f"Table {table_name} does not exist, so no deliveries are stored.")
    if not records:
        print("No captured deliveries.")
    for number, record in enumerate(records, start=1):
        print_record(number, record)


if __name__ == "__main__":
    main()
