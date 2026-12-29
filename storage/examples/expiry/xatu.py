# /// script
# requires-python = ">=3.10"
# dependencies = ["duckdb==2.0.1"]
# ///
"""Convert one Xatu mainnet partition to the statedump trace.bin format.

Source: https://ethpandaops.io/posts/xatu-execution-layer/ (ethPandaOps, CC BY 4.0).
Only touched state is observable. Emit an extra first block containing the first
known pre-values. Reads precede final diffs within a transaction. The data does
not identify the original order of EVM instructions or reverted call frames.
"""

import argparse
import pathlib
import struct
import subprocess

import duckdb

BASE = "https://data.ethpandaops.io/xatu/mainnet/databases/default/canonical_execution_"
TABLES = [
    "transaction", "storage_reads", "storage_diffs", "balance_reads",
    "balance_diffs", "nonce_reads", "nonce_diffs", "contracts",
]


def rows(db, sql):
    result = db.execute(sql)
    while batch := result.fetchmany(4096):
        yield from batch


def convert(directory, first, output):
    db = duckdb.connect(config={"threads": 4, "memory_limit": "4GB"})
    for table in TABLES:
        path = directory / f"{table}.parquet"
        if not path.exists():
            url = f"{BASE}{table}/1000/{first}.parquet"
            temp = path.with_suffix(".part")
            subprocess.run(
                ["curl", "-fsSL", "--max-time", "120", "--output", str(temp), url],
                check=True,
            )
            temp.rename(path)
        db.read_parquet(str(path)).create_view(f"x_{table}")
        bounds = db.execute(f"select min(block_number), max(block_number) from x_{table}").fetchall()[0]
        if bounds[0] is not None and not (first <= bounds[0] <= bounds[1] < first + 1000):
            raise ValueError(f"wrong partition in {path}")

    db.execute("""
        create macro raw(x) as unhex(substr(decode(x), 3));
        create macro word(x) as unhex(lpad(to_hex(x), 16, '0'));
        create table events as
            select block_number b, transaction_index t, 1 tag, raw(contract_address) a,
                   raw(slot) s, raw(value) prior, null::blob v from x_storage_reads
            union all select block_number, transaction_index, 2, raw(address), raw(slot),
                   raw(from_value), raw(to_value) from x_storage_diffs
            union all select block_number, transaction_index, 3, raw(address), null,
                   balance, null from x_balance_reads
            union all select block_number, transaction_index, 4, raw(address), null,
                   from_value, to_value from x_balance_diffs
            union all select block_number, transaction_index, 5, raw(address), null,
                   word(from_value), word(to_value) from x_nonce_diffs
            union all select block_number, transaction_index, 7, raw(address), null,
                   word(nonce), null from x_nonce_reads
            union all select c.block_number, t.transaction_index, 6, raw(c.contract_address),
                   null, null, raw(c.code_hash) from x_contracts c
                   join x_transaction t using(block_number, transaction_hash);
    """)
    seed = """
        select a, s, case when tag in (1,2) then 2 when tag in (3,4) then 4 else 5 end kind,
               arg_min(prior, (b,t,tag in (1,3,7))) initial
        from events where prior is not null group by a,s,kind order by a,s,kind
    """
    trace = """
        select b,t,if(tag=7,3,tag) kind,a,s,v
        from events group by all order by b,t,kind,a,s,v
    """
    with output.open("xb") as out:
        def emit(block, tx, records):
            out.write(struct.pack("<QII", block, tx, len(records)))
            out.writelines(records)

        def encode(tag, addr, slot, value):
            payload = (value[::-1] if tag == 4 else value) or b""
            record = bytes([tag]) + addr + (slot or b"") + payload
            if len(record) != (0, 53, 85, 21, 53, 29, 53)[tag]:
                raise ValueError("malformed field")
            return record

        records = [encode(tag, a, s, v) for a, s, tag, v in rows(db, seed) if any(v)]
        emit(first - 1, 0, records)
        print(f"initial field writes: {len(records)}")
        prev, records = (first, 0), []
        for b, t, tag, a, s, v in rows(db, trace):
            if (b, t) != prev:
                if records:
                    emit(*prev, records)
                prev, records = (b, t), []
            records.append(encode(tag, a, s, v))
        if records:
            emit(*prev, records)
        if prev[0] < first + 999:
            emit(first + 999, 0, [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path, help="cache for one 1000-block partition")
    parser.add_argument("output", type=pathlib.Path, help="new trace.bin file")
    parser.add_argument("--first", type=int, default=20_000_000)
    args = parser.parse_args()
    if args.first <= 0 or args.first % 1000:
        parser.error("--first must be a positive multiple of 1000")
    args.directory.mkdir(parents=True, exist_ok=True)
    convert(args.directory, args.first, args.output)
