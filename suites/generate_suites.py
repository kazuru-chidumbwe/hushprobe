#!/usr/bin/env python3
"""Write the suite manifests from profiles/ and the arm definitions below.

An arm is one library build plus one caller choice. Every profile in a suite runs once per
arm (the chip simulators are deterministic, so repeating a run adds nothing). Each entry
carries the outcome the oracle is expected to report; verify_manifest.py fails the run if
any differs.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
S, ST, SU, NA = "silent", "status_only", "surfaced", "not_applicable"
REPEAT_N = 100

# gmrtd arms: (variant, pin, allow_bac_fallback, guard)
GMRTD_ARMS = {
    "8fea245-default": ("8fea245", False, False),
    "64bd6ab-default": ("64bd6ab", False, False),
    "64bd6ab-allow-fallback": ("64bd6ab", True, False),
    "8fea245-guard": ("8fea245", False, True),
    "64bd6ab-guard": ("64bd6ab", False, True),
    "b861835-default": ("b861835", False, False),
    "b861835-allow-fallback": ("b861835", True, False),
    "b861835-guard": ("b861835", False, True),
}
JMRTD_ARMS = ("propagate", "catch-continue")
# Libraries with a single caller path, driven through cmd/chip-serve: arm name -> (library, driver)
SINGLE_ARMS = {"emrtd-dotnet": ("emrtd-dotnet", "dotnet"), "dmrtd": ("dmrtd", "dart"), "passauf": ("passauf", "rust")}

# Expected outcome per mechanism and arm. None means the arm does not apply to the mechanism.
EXPECT = {
    "PACE": {
        "8fea245-default": ST, "64bd6ab-default": SU, "64bd6ab-allow-fallback": ST,
        "8fea245-guard": SU, "64bd6ab-guard": SU, "propagate": SU, "catch-continue": S,
        # falls back to BAC; the returned document names the access control actually used
        "emrtd-dotnet": ST,
        # the caller chooses PACE or BAC up front; a PACE failure throws
        "dmrtd": SU,
        # passauf v0.2.0 (48b7cc7): session.rs read_document logs warn!(error) and falls back to BAC
        # on any PACE error (select_pace_info or do_pace_authentication, lines 426 to 445, 503 to 535);
        # the returned DocumentRead names the authentication used (Authentication::Bac), the only
        # record of it. Two exceptions, set per profile in pace_expect below.
        "passauf": ST,
    },
    "CA": {
        # opt-in arm: the BAC-fallback flag changes PACE only; CA and AA stay status-only as in the default arm
        "8fea245-default": ST, "64bd6ab-default": ST, "64bd6ab-allow-fallback": ST,
        "8fea245-guard": SU, "64bd6ab-guard": SU, "propagate": SU, "catch-continue": S,
        "emrtd-dotnet": None, "dmrtd": None,
        # passauf has Chip Authentication only as PACE-CAM, no MSE:Set KAT/AT CA after BAC
        "passauf": None,
    },
    "AA": {
        "8fea245-default": ST, "64bd6ab-default": ST, "64bd6ab-allow-fallback": ST,
        "8fea245-guard": SU, "64bd6ab-guard": SU, "propagate": SU, "catch-continue": S,
        "emrtd-dotnet": None, "dmrtd": SU,
        # passauf implements no Active Authentication (no INTERNAL AUTHENTICATE in the sources)
        "passauf": None,
    },
}
# JMRTD 0.8.9 AAAPDUSender.sendInternalAuthenticate returns the response data for any status
# word once a response object exists (an empty array counts), so doAA returns normally and no
# integrator pattern sees the failure. Both chips answer an error to INTERNAL AUTHENTICATE as a
# protected response (Doc 9303 Part 11 §9.8.3 and §9.8.5: only secure-messaging errors are
# answered in plain), so the response object survives for every status word. (An earlier Java
# in-process chip answered these errors in plain; there only (sw & 0x6700) == 0x6700 survived.)
def _jmrtd_aa_swallowed(sw: str) -> bool:
    return True


# JMRTD 0.8.9 EACCAAPDUSender.sendMSESetATIntAuth throws CardServiceException for any status
# word other than 9000, so doEACCA throws: propagate is surfaced for every status word, and
# catch-and-continue goes on to read EF.COM over the existing secure channel. That read succeeds
# (silent) unless the error desynchronised the channel: SecureMessagingAPDUSender.transmit returns
# a response whose status word matches (sw & 0x6700) == 0x6700 without unwrapping it, so the
# reader's send sequence counter falls one behind the chip's, the chip rejects the MAC of the next
# command, and the EF.COM read throws (surfaced, through the later read rather than the CA step).
def _jmrtd_ca_desyncs(sw: str) -> bool:
    return (int(sw, 16) & 0x6700) == 0x6700

CONTROL_EXPECT = {
    "CTRL-bac-only": {arm: NA for arm in EXPECT["PACE"]},
    "CTRL-pace-proprietary-params": {arm: NA for arm in EXPECT["PACE"]},
}
# Nothing is injected in the controls; returned_error shows which arms refuse the read anyway.
CONTROL_RETURNED_ERROR = {
    "CTRL-bac-only": {arm: False for arm in EXPECT["PACE"]},
    "CTRL-pace-proprietary-params": {
        "8fea245-default": False, "64bd6ab-default": True, "64bd6ab-allow-fallback": False,
        "8fea245-guard": True, "64bd6ab-guard": True, "propagate": True, "catch-continue": False,
        "emrtd-dotnet": False, "dmrtd": True,
        # passauf: a proprietary parameter ID is rejected by pace::select_pace_info ("reserved for
        # future use", mod.rs lines 308 to 316), so read_document falls back to BAC without an error
        "passauf": False,
    },
}



def _add_v132(table: dict) -> None:
    """v1.3.2 behaves as v1.1.3 in every arm measured here; expectations are copied, and the
    runs check that this holds."""
    for row in table.values():
        for suffix in ("default", "allow-fallback", "guard"):
            if f"64bd6ab-{suffix}" in row:
                row[f"b861835-{suffix}"] = row[f"64bd6ab-{suffix}"]



# How the chips of HushProbe 1.0.1 deliver a PACE fault changes three kinds of cell (docs/EMRTD.md):
#
# - 6C00 ("resend with the right length", ISO/IEC 7816-4): passauf resends the command (v0.2.0 while the answer is
#   6Cxx, src/iso7816.rs secure_exchange; v0.2.1 once). The fault fires once per run, so the resend is a command
#   after the fault: the harness chip answers it 6985, the independent chip passes it to OpenPACE, which completes
#   the step (recovered by resend). Either way the fault does not count as delivered: not_applicable, reported apart.
#   emrtd-dotnet resends once on 6Cxx with its last byte set to SW2 (PcscTransport.Transmit, src/Emrtd/Transport.cs
#   at 0433b3a; drivers/dotnet VpcdTransport.Transmit follows the same rule): the same reasoning makes its 6C00 cells
#   not_applicable. No other library resent a PACE, CA or AA command in any recorded run.
# - timeout (no answer; each driver's own read times out after 30 s): emrtd-dotnet falls back to BAC only on
#   CardException or CryptographicException (src/Emrtd/DocumentReader.cs, PACE catch); the transport's IOException
#   leaves DocumentReader.Read, as PcscTransport's PC/SC exceptions would: surfaced. Every other arm reads a missing
#   answer as it read the empty frame (gmrtd: no response bytes; JMRTD: CardServiceException; dmrtd: ComProviderError;
#   passauf: no response), and the chip answers the commands that follow: unchanged.
# - transport_abort (the chip closes the connection): every command after the fault fails too, so an arm that
#   recovered by falling back to BAC can no longer read. gmrtd with BAC fallback records the BAC error and then
#   fails to read EF.SOD, so ReadDocument returns an error (reader.go performBac, readEfSod); JMRTD
#   catch-and-continue fails at the applet selection before BAC (drivers/jmrtd JmrtdRead.readWithPace); emrtd-dotnet
#   gets the IOException as for timeout: surfaced. Arms that already returned an error at PACE are unchanged.
# - passauf, every channel fault: a missing answer makes v0.2.0 panic (caught at the call boundary, as passauf's own
#   FFI does, src/ffi/mod.rs) and v0.2.1 return SessionError::CardLost: surfaced.
TIMEOUT_SURFACED = {"emrtd-dotnet"}
ABORT_SURFACED = {"emrtd-dotnet", "catch-continue", "8fea245-default", "64bd6ab-allow-fallback",
                  "b861835-allow-fallback"}
REASON_6C00 = ("6C00: the library resends the command; the fault fires once, so the resend is a command after the "
               "fault and the run is not_applicable, reported apart")
REASON_6C00_DOTNET = ("6C00: emrtd-dotnet's transport resends the command once with its last byte set to SW2 "
                      "(PcscTransport.Transmit, src/Emrtd/Transport.cs; the driver's vpcd transport does the same); the "
                      "fault fires once, so the resend is a command after the fault and the run is not_applicable, "
                      "reported apart")
REASON_TIMEOUT = ("timeout: the transport's read times out (IOException); emrtd-dotnet falls back to BAC only on "
                  "CardException or CryptographicException, so the error reaches the caller")
REASON_ABORT = "transport_abort: the connection is closed, so the BAC fallback after the PACE failure fails as well"
REASON_CHANNEL_PASSAUF = "no answer: passauf v0.2.0 panics (caught at the call boundary), v0.2.1 returns CardLost"


def pace_fault_expect(expect: dict, channel: str, sw: str) -> tuple[dict, dict[str, str]]:
    """PACE expectations for one fault kind, and the reason for each arm the 1.0.1 chips change (see above)."""
    out, reasons = dict(expect), {}

    def set_(arm: str, outcome: str, reason: str) -> None:
        if out.get(arm) is not None:
            out[arm], reasons[arm] = outcome, reason

    if channel and channel != "sw":
        set_("passauf", SU, REASON_CHANNEL_PASSAUF)
        for arm in TIMEOUT_SURFACED if channel == "timeout" else ABORT_SURFACED if channel == "transport_abort" else ():
            set_(arm, SU, REASON_TIMEOUT if channel == "timeout" else REASON_ABORT)
    elif sw.upper() == "6C00":
        set_("passauf", NA, REASON_6C00)
        set_("emrtd-dotnet", NA, REASON_6C00_DOTNET)
    return out, reasons


def pace_expect(prof: dict) -> tuple[dict, dict[str, str]]:
    inj = prof.get("injection", {})
    return pace_fault_expect(EXPECT["PACE"], inj.get("pace_channel", ""), inj.get("pace_sw", ""))


def with_reasons(entries: list[dict], reasons: dict[str, str]) -> list[dict]:
    for e in entries:
        r = reasons.get(e.get("arm", e["variant"]))
        if r:
            e["expect_reason"] = r
    return entries


def expect_for(prof: dict, mechanism: str) -> dict[str, str | None]:
    expect = dict(EXPECT[mechanism])
    if mechanism == "AA" and _jmrtd_aa_swallowed(prof["aa_injection"]["aa_sw"]):
        expect["propagate"] = S
        expect["catch-continue"] = S
    if mechanism == "CA" and _jmrtd_ca_desyncs(prof["ca_injection"]["ca_sw"]):
        expect["catch-continue"] = SU
    return expect


def load_profiles(sub: str) -> list[tuple[str, dict]]:
    return [
        (f"profiles/{sub}/{p.name}", json.loads(p.read_text(encoding="utf-8")))
        for p in sorted((ROOT / "profiles" / sub).glob("*.json"))
    ]


INDEPENDENT_EXPECT = {
    "PACE": {arm: NA for arm in EXPECT["PACE"]},
    "AA": {
        "8fea245-default": ST, "64bd6ab-default": ST, "64bd6ab-allow-fallback": ST,
        "8fea245-guard": SU, "64bd6ab-guard": SU, "propagate": S, "catch-continue": S,
        "emrtd-dotnet": None, "dmrtd": SU, "passauf": None,
    },
}
# On the independent chip (random ephemeral keys) gmrtd and dmrtd occasionally fail PACE
# for real: gmrtd does not pad the ECDH shared secret (about 1 in 256 runs), dmrtd does not pad
# EC coordinates (a few per cent). When that happens the targeted step is never reached and the
# run is not applicable, and their entries allow it. JMRTD and emrtd-dotnet complete PACE in every
# run and stay pinned exactly.
INDEPENDENT_PACE_FLAKY = {"gmrtd", "dmrtd"}


for _table in (EXPECT, CONTROL_EXPECT, CONTROL_RETURNED_ERROR, INDEPENDENT_EXPECT):
    _add_v132(_table)

# PACE failed by the independent chip: predicted as on the harness chip, measured below.
INDEPENDENT_PACE_FAULT = dict(EXPECT["PACE"])


def entries_for(
    rel: str,
    prof: dict,
    cell: str,
    expect: dict[str, str | None],
    returned_error: dict[str, bool] | None = None,
    observation: dict[str, bool] | None = None,
) -> list[dict]:
    out = []
    for arm, (pin, fallback, guard) in GMRTD_ARMS.items():
        if expect.get(arm) is None:
            continue
        out.append({
            "scenario_id": f"{prof['id']}-gmrtd-{arm}",
            "test_case": prof["id"],
            "library": "gmrtd",
            "variant": arm,
            "cell": cell,
            "driver": "go",
            "command": "gmrtd-read",
            "gmrtd_pin": pin,
            "allow_bac_fallback": fallback,
            "guard": guard,
            "profile": rel,
            "expect_outcome": expect[arm],
        })
    for arm in JMRTD_ARMS:
        if expect.get(arm) is None:
            continue
        out.append({
            "scenario_id": f"{prof['id']}-jmrtd-{arm}",
            "test_case": prof["id"],
            "library": "jmrtd",
            "variant": arm,
            "cell": cell,
            "driver": "java",
            "integrator": arm,
            "profile": rel,
            "expect_outcome": expect[arm],
        })
    for arm, (library, driver) in SINGLE_ARMS.items():
        if expect.get(arm) is None:
            continue
        out.append({
            "scenario_id": f"{prof['id']}-{library}-default",
            "test_case": prof["id"],
            "library": library,
            "variant": "default",
            "arm": arm,
            "cell": cell,
            "driver": driver,
            "profile": rel,
            "expect_outcome": expect[arm],
        })
    for e in out:
        if prof.get("icao_p4"):
            e["icao_p4"] = prof["icao_p4"]
        want = dict(observation or {})
        if returned_error:
            want["returned_error"] = returned_error[e.get("arm", e["variant"])]
        if want:
            e["expect_observation"] = want
    return out


# NFCPassportReader (iOS): one arm, run by .github/workflows/ios.yml in the iOS Simulator.
# TagReader.send treats a response as an error only when sw1 != 0x90 AND sw2 != 0x00 (upstream
# PR #272), so every status word with SW2 = 00 reaches the caller as a success response. For PACE
# and CA the step is still recorded as failed; Active Authentication then fails verification
# without an error (status-only) instead of throwing (surfaced).
def ios_expect(prof: dict) -> str:
    mechanism = prof["mechanism"]
    if prof["id"].startswith("CTRL-") or prof.get("condition") == "pace_success":
        return NA
    if mechanism == "AA":
        sw = prof.get("aa_injection", {}).get("aa_sw") or prof.get("vsmartcard", {}).get("aa_sw")
        return ST if sw.endswith("00") else SU
    if mechanism == "PACE":
        inj, vs = prof.get("injection") or {}, prof.get("vsmartcard") or {}
        channel = inj.get("pace_channel") or vs.get("pace_channel")
        if channel == "transport_abort":
            return SU  # the connection is gone: the BAC fallback's first command throws to the caller
        mse = inj.get("pace_fail_on", "mse_set_at") == "mse_set_at" if inj else vs.get("pace_step") == "mse"
        if mse and not channel and (inj.get("pace_sw") or vs.get("pace_sw", "")).endswith("00"):
            return NA  # SW2 00 at MSE:Set AT reads as success, so General Authenticate follows the fault
    if mechanism == "CA":
        sw = (prof.get("ca_injection") or {}).get("ca_sw") or (prof.get("vsmartcard") or {}).get("ca_sw", "")
        if sw.endswith("00"):
            return NA  # as for PACE: SW2 00 at MSE:Set AT reads as success, so General Authenticate follows the fault
    return ST  # PACE falls back to BAC; CA is recorded in chipAuthenticationStatus


def ios_cell(p: dict) -> str:
    """Same cells as the Linux suites: controls and positive controls are their own cell."""
    if p["id"].startswith("CTRL-") or p.get("condition") == "pace_success":
        return p["id"]
    return ("VSC-" if p.get("peer") == "vsmartcard" else "") + p["mechanism"]


def ios_entries() -> list[dict]:
    out = []
    for sub in ("pace", "ca", "aa", "controls", "independent"):
        for rel, p in load_profiles(sub):
            e = {
                "scenario_id": f"{p['id']}-nfcpassportreader-default",
                "test_case": p["id"],
                "library": "nfcpassportreader",
                "variant": "default",
                "cell": ios_cell(p),
                "driver": "ios",
                "profile": rel,
                "expect_outcome": ios_expect(p),
            }
            if p.get("icao_p4"):
                e["icao_p4"] = p["icao_p4"]
            if p.get("condition") == "pace_success" and p.get("vsmartcard", {}).get("card_access") != "npa":
                e["expect_observation"] = {"succeeded": True, "returned_error": False}
            out.append(e)
    return out


# passauf v0.2.1 (05098d8) fixes the panic on a missing answer (73e9384: read_document returns SessionError::CardLost)
# and the endless 6C resend (53b3650: one resend). Every other expectation is as for v0.2.0.
V021_REASONS = {
    "channel": "v0.2.1: no answer becomes ExchangeError::NoResponse and read_document returns SessionError::CardLost "
               "(src/iso7816.rs secure_exchange, src/session.rs), no panic",
    "6C00": "v0.2.1: 6C resent once (src/iso7816.rs secure_exchange); the fault fires once, so the resend is a command "
            "after the fault and the run is not_applicable, reported apart",
}


def passauf_v021(suites: dict[str, list[dict]]) -> list[dict]:
    """The passauf entries of the named suites, for the v0.2.1 build; source_suite names where each came from."""
    out = []
    for source, entries in suites.items():
        for e in entries:
            if e["library"] != "passauf":
                continue
            # icao_p4 stays with the source suite (docs/ICAO-COVERAGE.md lists the suites that run each case)
            n = {k: v for k, v in e.items() if k not in ("expect_reason", "icao_p4")}
            # The single run and the repeat series of one profile keep one id, as in their source suites: the
            # manifest pools them into one cell under that id, and the verifier looks every expected id up there.
            n["scenario_id"] = e["scenario_id"].replace("-passauf-default", "-passauf021-default")
            n["variant"] = "v0.2.1"
            n["source_suite"] = source
            prof = json.loads((ROOT / e["profile"]).read_text(encoding="utf-8"))
            inj, vs = prof.get("injection", {}), prof.get("vsmartcard", {})
            if inj.get("pace_channel") or vs.get("pace_channel"):
                n["expect_reason"] = V021_REASONS["channel"]
            elif (inj.get("pace_sw") or vs.get("pace_sw") or "").upper() == "6C00":
                n["expect_reason"] = V021_REASONS["6C00"]
            out.append(n)
    return out


def write(suite_id: str, description: str, entries: list[dict]) -> None:
    doc = {"suite_id": suite_id, "description": description, "seed": 1, "n": 1, "entries": entries}
    path = ROOT / "suites" / f"{suite_id}.json"
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote suites/{suite_id}.json ({len(entries)} runs)")


def main() -> None:
    pace = [e for rel, p in load_profiles("pace") for e in with_reasons(entries_for(rel, p, "PACE", pace_expect(p)[0]),
                                                                         pace_expect(p)[1])]
    write("pace", "PACE failure injected at two points, 16 failure kinds; gmrtd at both pins, guard, opt-in; JMRTD integrator patterns.", pace)

    ca_aa = [e for rel, p in load_profiles("ca") for e in entries_for(rel, p, "CA", expect_for(p, "CA"))]
    ca_aa += [e for rel, p in load_profiles("aa") for e in entries_for(rel, p, "AA", expect_for(p, "AA"))]
    write("ca-aa", "Chip and Active Authentication rejected after BAC; gmrtd at three pins with and without guard; JMRTD integrator patterns.", ca_aa)

    controls = [
        e
        for rel, p in load_profiles("controls")
        for e in entries_for(rel, p, p["id"], CONTROL_EXPECT[p["id"]], CONTROL_RETURNED_ERROR[p["id"]])
    ]
    write("controls", "No-injection control (BAC-only chip) and interoperability control (proprietary PACE domain parameters).", controls)

    independent = []
    for rel, p in load_profiles("independent"):
        if p["mechanism"] == "PACE" and p.get("vsmartcard", {}).get("pace_step"):
            # PACE failed by the independent chip at one step. The chip also answers BAC (install_bac),
            # so every arm meets the same choice as on the harness chip; see INDEPENDENT_PACE_FAULT.
            entries = entries_for(rel, p, "VSC-PACE", INDEPENDENT_PACE_FAULT)
            for e in entries:
                if e["library"] in INDEPENDENT_PACE_FLAKY:
                    e["expect_outcome"] = [e["expect_outcome"], NA]
            independent += entries
        elif p["mechanism"] == "PACE":
            # Positive controls: nothing is injected, so every arm is not applicable. JMRTD and
            # emrtd-dotnet must also complete PACE and the read; gmrtd and dmrtd may fail PACE
            # intermittently (see INDEPENDENT_PACE_FLAKY).
            entries = entries_for(rel, p, p["id"], INDEPENDENT_EXPECT["PACE"])
            multi = p.get("vsmartcard", {}).get("card_access") == "npa"
            for e in entries:
                if multi and e["library"] == "dmrtd":
                    # dmrtd reads only the first SecurityInfo, misses PACE and reads over BAC
                    # without telling the caller that the chip offered PACE (a silent downgrade)
                    e["expect_observation"] = {"succeeded": False, "returned_error": False}
                elif e["library"] not in INDEPENDENT_PACE_FLAKY:
                    e["expect_observation"] = {"succeeded": True, "returned_error": False}
            independent += entries
        else:
            entries = entries_for(rel, p, "VSC-AA", INDEPENDENT_EXPECT["AA"])
            for e in entries:
                if e["library"] in INDEPENDENT_PACE_FLAKY:
                    e["expect_outcome"] = [e["expect_outcome"], NA]
            independent += entries
    write("independent", "Independent vsmartcard/OpenPACE chip: PACE positive control; AA rejected under secure messaging.", independent)

    # PACE positive control repeated per library: how often each library fails PACE for real against the independent
    # chip (INDEPENDENT_PACE_FLAKY).
    repeat_arms = {"8fea245-default", "64bd6ab-default", "b861835-default", "propagate", "emrtd-dotnet", "dmrtd", "passauf"}
    repeat = []
    for rel, p in load_profiles("independent"):
        if p["id"] != "VSC-pace-success":
            continue
        for e in entries_for(rel, p, "VSC-PACE-REPEAT", INDEPENDENT_EXPECT["PACE"]):
            if e.get("arm", e["variant"]) in repeat_arms:
                e["n"] = REPEAT_N
                repeat.append(e)
    write("independent-repeat", f"PACE positive control on the independent chip, {REPEAT_N} runs per library.", repeat)

    write("passauf-v021", "passauf v0.2.1 (05098d8), built from drivers/rust-v0.2.1 "
          "(HUSHPROBE_PASSAUF_DRIVER=drivers/rust-v0.2.1): the passauf entries of the pace, independent and controls "
          "suites, and the PACE positive control 100 times.", passauf_v021({"pace": pace, "independent": independent, "controls": controls, "independent-repeat": repeat}))

    write("ios", "NFCPassportReader in the iOS Simulator: every harness and independent-chip profile (.github/workflows/ios.yml).",
          ios_entries())

    smoke_profile = "profiles/pace/PACE-mse-set-at-6fff.json"
    smoke = [e for e in pace if e["profile"] == smoke_profile]
    write("smoke", "One PACE profile across every arm.", smoke)


if __name__ == "__main__":
    main()
