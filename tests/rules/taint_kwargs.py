# https://github.com/semgrep/semgrep/issues/11586
# Tests for taint propagation through Python **kwargs

# Test 1: **kwargs parameter is tracked as a taint source.
# With fix, ParamHashSplat is now a recognized IL param (not FixmeParam),
# so the focus-metavariable source pattern can taint kwargs inside the body.
def test_kwargs_param_direct(**kwargs):
    #ruleid: test_kwargs_param
    sink(kwargs)

def test_kwargs_param_via_get(**kwargs):
    x = kwargs.get("key")
    #ruleid: test_kwargs_param
    sink(x)

def test_kwargs_param_via_field(**kwargs):
    x = kwargs["key"]
    #ruleid: test_kwargs_param
    sink(x)

def test_kwargs_param_ok(x, y):
    # x and y are regular params, not matched by **$KW source pattern
    #ok: test_kwargs_param
    sink(x)

# Test 2: HashSplat at call sites: sink(**tainted_dict) should propagate taint.
def test_hashsplat_call_site(param1):
    x = tainted
    #ruleid: test_hashsplat_arg
    sink(**x)
