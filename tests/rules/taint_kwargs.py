# https://github.com/semgrep/semgrep/issues/11586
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
    #ok: test_kwargs_param
    sink(x)

def test_hashsplat_call_site(param1):
    x = tainted
    #ruleid: test_hashsplat_arg
    sink(**x)
