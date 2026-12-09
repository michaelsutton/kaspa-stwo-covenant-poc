"""Lower the fixed Stwo recursion circuit and response schedule to Argent."""

from collections import defaultdict
import json
from pathlib import Path
import struct

DIRECTORY = Path(__file__).resolve().parent
IR_PATH = DIRECTORY.parents[1] / "tests/stwo_staged/data/circuit_composition_ir.json"
M31 = 2**31 - 1
LOG_TRACE = 21
COMPONENT_LOGS = (17, 21, 17, 18, 20, 16, 20, 8, 14, 18, 16)
INTERACTION_COLUMNS = (4, 8, 24, 12, 52, 4, 32, 4, 4, 4, 4)
GROUPS = 13
CONTEXT_GROUPS = 7976


def field(*limbs):
    return f"byte[{4 * len(limbs)}](0x{struct.pack('<' + 'I' * len(limbs), *limbs).hex()})"


ZERO = field(0, 0, 0, 0)
ONE = field(1, 0, 0, 0)


def opening(offset):
    return f"byte[16](OpTxPayloadSubstr({offset}, {offset + 16}))"


def openings_and_responses():
    offsets = {}
    responses = []
    cursor = 304

    def append(name, index):
        nonlocal cursor
        offsets[name, index] = cursor
        cursor += 16
        return cursor - 16

    for name, count in (("pre", 45), ("trace", 114)):
        for index in range(count):
            responses.append((0, append(name, index)))

    column = 0
    for component, count in enumerate(INTERACTION_COLUMNS):
        previous_group = 1 if component == 0 else component + 2
        for within_component in range(count):
            cumulative = within_component >= count - 4
            previous = append("intp", column) if cumulative else None
            current = append("int", column)
            if cumulative:
                # The exporter orders cumulative responses by previous point, shifted point, then base point.
                responses.extend(((previous_group, current), (2, previous)))
            responses.append((0, current))
            column += 1

    for index in range(8):
        responses.append((0, append("comp", index)))
    for index in range(len(COMPONENT_LOGS)):
        offsets["cs", index] = 128 + 16 * index
    assert cursor == 6112
    assert len(responses) == 407
    return offsets, responses


def inverse_constraint(gates, index):
    hint_id = gates[index]["o"]
    for gate in gates[index + 1:]:
        if gate["op"] != "mul":
            continue
        for argument, other in (("a", "b"), ("b", "a")):
            if gate[argument].get("d") != hint_id:
                continue
            product = {"d": gate["o"]}
            one = {"c": [1, 0, 0, 0]}
            assert any(
                gate["op"] == "eq" and (gate["a"], gate["b"]) in ((product, one), (one, product))
                for gate in gates
            ), "inverse hint must be constrained to multiply to one"
            return gate[other]
    raise ValueError("inverse hint without multiplication constraint")


def composition(offsets):
    gates = json.loads(IR_PATH.read_text(encoding="utf-8"))
    inverse_inputs = {
        index: inverse_constraint(gates, index)
        for index, gate in enumerate(gates)
        if gate["op"] == "hint"
    }

    def inputs(index, gate):
        if gate["op"] == "hint":
            return (inverse_inputs[index],)
        return gate["a"], gate["b"]

    last_use = {}
    for index, gate in enumerate(gates):
        for operand in inputs(index, gate):
            if "d" in operand:
                last_use[operand["d"]] = index
    dying = defaultdict(list)
    for wire, index in last_use.items():
        dying[index].append(wire)

    slots = {}
    available = []
    slot_count = 0

    def resolve(operand):
        if "d" in operand:
            return f"wire_{slots[operand['d']]}"
        if "c" in operand:
            return field(*operand["c"])
        name, index = operand["i"], operand["k"]
        if name in {"z", "alpha", "coeff", "px"}:
            assert index == 0
            return name
        return opening(offsets[name, index])

    commands = []
    for index, gate in enumerate(gates):
        arguments = tuple(resolve(operand) for operand in inputs(index, gate))
        # Mutating a recycled slot evaluates the entire right-hand side before rebinding it.
        for wire in dying[index]:
            available.append(slots.pop(wire))
        match gate["op"]:
            case "eq":
                commands.append(f"    require({arguments[0]} == {arguments[1]});")
                continue
            case "hint":
                expression = f"qm31Inv({arguments[0]})"
            case "add" | "sub" | "mul" as operator:
                expression = f"qm31{operator.capitalize()}({', '.join(arguments)})"
            case operator:
                raise ValueError(f"unknown circuit gate {operator}")
        if available:
            slot = available.pop()
        else:
            slot = slot_count
            slot_count += 1
        wire = gate["o"]
        commands.append(f"    wire_{slot} = {expression};")
        if wire in last_use:
            slots[wire] = slot
        else:
            available.append(slot)

    assert slot_count < 210, f"composition requires {slot_count} live slots"
    return [
        "fn verify_composition(byte[16] z, byte[16] alpha, byte[16] coeff, byte[16] px) {",
        *(f"    byte[16] wire_{slot} = {ZERO};" for slot in range(slot_count)),
        *commands,
        "}",
    ]


def circle_generator(log_order):
    x, y = 2, 1268011823
    for _ in range(log_order, 31):
        x, y = (x * x - y * y) % M31, (2 * x * y) % M31
    return x, y


def group_rotations():
    rotations = [(1, 0)] * GROUPS
    for component, log_size in enumerate(COMPONENT_LOGS):
        group = 1 if component == 0 else component + 2
        rotations[group] = circle_generator(LOG_TRACE - log_size)
    x, y = circle_generator(LOG_TRACE)
    rotations[2] = x, -y % M31
    return rotations


def deep(responses):
    yield "fn setup_imag(byte[16] value) -> byte[16] {"
    yield "    return byte[16](byte[](0x0000000000000000) + value.slice(8, 16));"
    yield "}"
    yield ""
    yield "fn verify_deep(byte[16] x, byte[16] y, byte[16] oqc) {"
    yield f"    byte[16] power = {field(0, 0, M31 - 2, 0)};"
    yield f"    byte[16] value = {ZERO};"
    for group in range(GROUPS):
        yield f"    byte[16] a{group} = {ZERO};"
        yield f"    byte[16] weighted{group} = {ZERO};"

    for index, (group, offset) in enumerate(responses):
        if index:
            yield "    power = qm31Mul(power, oqc);"
        yield f"    value = {opening(offset)};"
        yield f"    a{group} = qm31Add(a{group}, qm31Mul(power, byte[16](byte[](0x0000000000000000) + value.slice(8, 16))));"
        yield f"    weighted{group} = qm31Add(weighted{group}, qm31Mul(power, value));"

    yield f"    byte[16] product = {ONE};"
    for group, (cx, cy) in enumerate(group_rotations()):
        yield "    {"
        if (cx, cy) == (1, 0):
            yield "        byte[16] gx = x;"
            yield "        byte[16] gy = y;"
        else:
            yield f"        byte[16] gx = qm31Sub(qm31Mul(x, {field(cx)}), qm31Mul(y, {field(cy)}));"
            yield f"        byte[16] gy = qm31Add(qm31Mul(x, {field(cy)}), qm31Mul(y, {field(cx)}));"
        yield "        byte[16] d = setup_imag(gy);"
        yield "        byte[16] e = setup_imag(gx);"
        yield "        byte[16] f = qm31Sub(qm31Mul(d, gx), qm31Mul(e, gy));"
        yield f"        byte[16] b = qm31Sub(qm31Mul(d, weighted{group}), qm31Mul(a{group}, gy));"
        yield "        product = qm31Mul(product, d);"
        yield f"        byte[80] group = a{group} + b + d + e + f;"
        start = CONTEXT_GROUPS + group * 80
        yield f"        require(byte[](group) == OpTxPayloadSubstr({start}, {start + 80}));"
        yield "    }"
    yield f"    require(product != {ZERO});"
    yield "}"


def main():
    offsets, responses = openings_and_responses()
    lines = [
        "// Generated by generate_setup.py from the fixed Cairo recursion circuit.",
        "// Composition wires share storage once their final gate has consumed them.",
        "",
        *composition(offsets),
        "",
        *deep(responses),
    ]
    (DIRECTORY / "setup_generated.ag").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
