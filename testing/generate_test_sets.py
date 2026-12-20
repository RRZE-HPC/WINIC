import sys
import os
from typing import Literal
import yaml

import parse_master as pm


script_dir = os.path.dirname(os.path.abspath(__file__))
data_path = f"{script_dir}/../data"
dbg = False


def debug(message):
    if dbg:
        print(message)


def read_WINIC_db(path: str):
    with open(path, "r") as file:
        raw_content = file.read()
    return yaml.load(raw_content, Loader=yaml.CSafeLoader)["instructions"]


error_types = [
    "[ERROR_ILLEGAL_INSTRUCTION]",
    "[ERROR_NO_HELPER]",
    "[ERROR_ASSEMBLY]",
    "[ERROR_UNROLL_ANOMALY]",
    "[ERROR_SIGSEGV]",
    "[ERROR_SIGNAL]",
    "[ERROR_NO_REGISTERS]",
    "[SKIP_PSEUDO_INSTRUCTION]",
    "[SKIP_IS_CALL]",
    "[SKIP_IS_BRANCH]",
    "[SKIP_IS_RETURN]",
    "[SKIP_IS_X87FP]",
    "[SKIP_NO_MNEMONIC]",
    "[SKIP_BLACKLISTED_REGISTER]",
]

type set_types = Literal["TP", "LAT_HELPER", "LAT"]

delim = [" ", "\t", "("]


def parse_lat_errors(lat_file: str) -> set[str]:
    lat_errors = []
    # collect 5 instructions of every error/skip reasonfrom latency report
    for e in error_types:
        lat_errors += pm.parse_relative_to(lat_file, e, 0, 2, "custom", custom_delim=delim, anchor_at_line_start=True)[
            :5
        ]

    debug(f"latency errors: {len(lat_errors)}")
    debug(lat_errors)
    return set(lat_errors)


def parse_tp_errors(tp_file: str) -> set[str]:
    tp_errors = []
    # collect 5 instructions of every error/skip reason from throughput report
    for e in error_types:
        tp_errors += pm.parse_relative_to(tp_file, e, 0, -3, "custom", custom_delim=delim)[:5]

    debug(f"throughput errors: {len(tp_errors)}")
    debug(tp_errors)
    return set(tp_errors)


def parse_tp_helpers(tp_file: str) -> set[str]:
    helper_instrs = set(pm.parse_relative_to(tp_file, "Helper:", 0, 8, "custom", custom_delim=delim))
    debug(f"helper instrs: {len(helper_instrs)}")
    debug(helper_instrs)
    return set(helper_instrs)


def parse_lat_dependencies(lat_file: str) -> set[str]:
    dependency_instrs = set(pm.parse_relative_to(lat_file, "Dependencies:", 1, 1, "custom", custom_delim=delim))
    dependency_instrs = dependency_instrs.union(
        set(pm.parse_relative_to(lat_file, "Dependencies:", 2, 1, "custom", custom_delim=delim))
    )
    debug(f"dependency instrs: {len(dependency_instrs)}")
    debug(dependency_instrs)
    return set(dependency_instrs)


def gen_from_operand_combinations(winic_db: str) -> set[str]:
    from_operands = []
    # gather one instruction for every operand type combination
    db = read_WINIC_db(winic_db)
    operand_combinations: set[str] = set()

    def op_hash(op):
        cl = op["class"] if "class" in op else ""
        name = op["name"] if "name" in op else ""
        width = op["width"] if "width" in op else ""
        read = op["read"] if "read" in op else ""
        write = op["write"] if "write" in op else ""
        return f"{cl}{name}{width}{read}{write}"

    for db_entry in db:
        hash = ",".join([op_hash(op) for op in db_entry["operands"]])
        if hash not in operand_combinations:
            operand_combinations.add(hash)
            from_operands.append(db_entry["llvmName"])

    debug(f"selected from operand combinations: {len(from_operands)}")
    return set(from_operands)


# parse database and report files to assemble a reduced set of instructions that:
# has every operand combination
# has every type of error
def generate_reduced_is(
    winic_db: str, tp_report: str, lat_report: str, mode: Literal["TP", "LAT_HELPER", "LAT", "ALL"]
) -> set:
    with open(tp_report, "r") as f:
        tp_file = f.read()
    with open(lat_report, "r") as f:
        lat_file = f.read()

    all_inst = set()

    if mode in ["ALL", "TP"]:
        all_inst = all_inst.union(parse_tp_errors(tp_file))
        all_inst = all_inst.union(parse_tp_helpers(tp_file))

    if mode in ["ALL", "LAT", "LAT_HELPER"]:
        all_inst = all_inst.union(parse_lat_dependencies(lat_file))

    if mode in ["ALL", "LAT"]:
        all_inst = all_inst.union(parse_lat_errors(lat_file))

    if mode in ["ALL", "TP", "LAT"]:
        all_inst = all_inst.union(gen_from_operand_combinations(winic_db))

    debug(f"total: {len(all_inst)}")
    return all_inst


# parse set of instructions that occurr in a a database diff
def parse_diff(diff_path: str) -> set:
    with open(diff_path, "r") as f:
        file = f.read()

    result: set[str] = set()
    for line in file.splitlines():
        if len(line) == 0:
            continue
        if not line[0].isdigit():
            result.add(line.split(" ")[0])
    return result


# TP, LAT_HELPER, LAT, ALL modes:
# collect instructions of specified type and print to console
# GENERATE mode:
# generate all sets and save them to files
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: generate_test_sets.py <arch> [TP, LAT_HELPER, LAT, ALL, GENERATE]")
        exit(1)
    arch = sys.argv[1]
    if len(sys.argv) >= 3:
        mode = sys.argv[2]
    else:
        mode = "GENERATE"

    if arch == "x86":
        db_path = f"{data_path}/x86/zen4/zen4.yaml"
        tp_report = f"{data_path}/x86/zen4/report_TP_2026-09-28_20-15-40"
        lat_report = f"{data_path}/x86/zen4/report_LAT_2026-09-28_23-26-40"
        diff_path_tp = f"{script_dir}/diff_tp"
        diff_path_lat = f"{script_dir}/diff_lat"
    else:
        # TODO other arches
        pass

    if mode != "GENERATE":
        # collect instructions and print to console
        reduced_instruction_set = generate_reduced_is(db_path, tp_report, lat_report, mode)

        # remove instructions that have varying results
        if os.path.exists(diff_path_tp) and mode in ["ALL", "TP"]:
            diffs_tp = parse_diff(diff_path_tp)
            reduced_instruction_set = reduced_instruction_set.difference(diffs_tp)

        if os.path.exists(diff_path_lat) and mode in ["ALL", "LAT"]:
            diffs_lat = parse_diff(diff_path_lat)
            reduced_instruction_set = reduced_instruction_set.difference(diffs_lat)

        print("\n".join(sorted(reduced_instruction_set)))
    else:
        # collect TP
        reduced_instruction_set = generate_reduced_is(db_path, tp_report, lat_report, "TP")

        if os.path.exists(diff_path_tp):
            diffs_tp = parse_diff(diff_path_tp)
            reduced_instruction_set = reduced_instruction_set.difference(diffs_tp)

        with open(f"{script_dir}/testset_{arch}_TP", "w") as f:
            f.write(" ".join(sorted(reduced_instruction_set)))

        # collect LAT
        reduced_instruction_set = generate_reduced_is(db_path, tp_report, lat_report, "LAT")

        if os.path.exists(diff_path_lat):
            diffs_lat = parse_diff(diff_path_lat)
            reduced_instruction_set = reduced_instruction_set.difference(diffs_lat)

        with open(f"{script_dir}/testset_{arch}_LAT", "w") as f:
            f.write(" ".join(sorted(reduced_instruction_set)))

        # collect small set with only latency helpers
        reduced_instruction_set = generate_reduced_is(db_path, tp_report, lat_report, "LAT_HELPER")

        with open(f"{script_dir}/testset_{arch}_LAT_HELPER", "w") as f:
            f.write(" ".join(sorted(reduced_instruction_set)))
