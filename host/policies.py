"""An evaluation policy the user sends with a CBOM, checked before a tool reads it.

The format is pkic/cbom's (docs/methodology/policy.schema.json). Only what evaluate_policy.py reads for its
"algorithm-transition" method is accepted, and a shared classification set only when it is the pinned one: a policy
names that set by file, and the evaluator opens the file it names.
"""

import datetime
import json

METHOD = "algorithm-transition"
#: The evaluator's time grows with a CBOM's algorithms times these, and a run holds one of two slots.
MAX_RULES, MAX_ATTRIBUTES = 100, 50
#: It also copies an entry's text into each finding.
MAX_TEXT = 500
WHEN = {"quantumVulnerable": bool, "securityStrength": int, "securityStrengthBelow": int, "securityStrengthAtLeast": int}


def _need(ok, what):
    if not ok:
        raise ValueError(what)


def _is(value, kind):
    return isinstance(value, kind) and not (kind is int and isinstance(value, bool))


def _date(value):
    try:
        return isinstance(value, str) and datetime.date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _short(value):
    """No text in value, a key included, is longer than MAX_TEXT."""
    if isinstance(value, dict):
        return all(len(k) <= MAX_TEXT and _short(v) for k, v in value.items())
    return all(map(_short, value)) if isinstance(value, list) else not isinstance(value, str) or len(value) <= MAX_TEXT


def check(policy, pinned_policy):
    """Raise ValueError, with a message for the user, unless the evaluator can use this policy. pinned_policy is the
    path of the working group's example, whose classification set is the one that may be named."""
    _need(policy.get("policyFormat") == "pkic.cbom.policy", "policyFormat is not pkic.cbom.policy")
    _need(policy.get("method") == METHOD, "method must be %s" % METHOD)
    for key in ("policyId", "version"):
        value = policy.get(key)
        _need(isinstance(value, str) and 0 < len(value) <= 200 and value.isprintable(),
              "%s must be 1 to 200 printable characters" % key)
    inputs = policy.get("inputs")
    attributes = inputs.get("attributes") if isinstance(inputs, dict) else None
    _need(isinstance(attributes, list) and 0 < len(attributes) <= MAX_ATTRIBUTES
          and all(isinstance(a, str) for a in attributes) and len(set(attributes)) == len(attributes),
          "inputs.attributes must list 1 to %d different attributes to evaluate, such as keyExchange" % MAX_ATTRIBUTES)
    named = policy.get("classificationSource")
    if named is not None:
        with open(pinned_policy, encoding="utf-8") as fh:
            pinned = json.load(fh)["classificationSource"]
        _need(named == pinned, "classificationSource must be the one of the working group's example policy, %s %s, "
                               "or be left out" % (pinned["setId"], pinned["version"]))
    entries = policy.get("classification", [])
    _need(isinstance(entries, list) and (entries or named is not None),
          "the policy classifies no algorithm: give classification entries, or classificationSource")
    _need(_short([entries, policy.get("schedule"), attributes]),
          "a text in classification, schedule or inputs.attributes is longer than %d characters" % MAX_TEXT)
    for i, e in enumerate(entries):
        names = e.get("names") if isinstance(e, dict) else None
        _need(isinstance(names, list) and names and all(isinstance(n, str) for n in names)
              and isinstance(e.get("quantumVulnerable"), bool)
              and ("securityStrength" not in e or _is(e["securityStrength"], int)),
              "classification entry %d needs names, quantumVulnerable (true or false) and, if given, "
              "securityStrength as a whole number" % (i + 1))
    schedule = policy.get("schedule")
    _need(isinstance(schedule, list) and 0 < len(schedule) <= MAX_RULES,
          "schedule must have 1 to %d rules" % MAX_RULES)
    for i, rule in enumerate(schedule):
        when = rule.get("when") if isinstance(rule, dict) else None
        _need(isinstance(when, dict) and all(k in WHEN and _is(v, WHEN[k]) for k, v in when.items()),
              "schedule rule %d: when may hold only %s" % (i + 1, ", ".join(WHEN)))
        dates = [k for k in ("deprecatedAfter", "disallowedAfter") if k in rule]
        _need(all(_date(rule[k]) for k in dates), "schedule rule %d: a date must be YYYY-MM-DD" % (i + 1))
        _need(rule.get("status") in ("acceptable", "deprecated", "disallowed") if "status" in rule else dates,
              "schedule rule %d needs a status (acceptable, deprecated or disallowed) or a date" % (i + 1))
