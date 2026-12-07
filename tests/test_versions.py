import provision_agent as pa


def test_connector_not_on_main_box_is_refused():
    """An agent can only install connectors the main box has, at its version."""
    import pytest
    catalog = [{"name": "fortigate-firewall", "version": "5.4.0", "label": "FortiGate", "system": False}]
    assert pa.validate_connectors("fortigate", catalog) == "fortigate-firewall:5.4.0"
    with pytest.raises(pa.ConfigError, match="acronis"):
        pa.validate_connectors("acronis", catalog)
    with pytest.raises(pa.ConfigError, match="5.5.0"):
        pa.validate_connectors("fortigate-firewall:5.5.0", catalog)
