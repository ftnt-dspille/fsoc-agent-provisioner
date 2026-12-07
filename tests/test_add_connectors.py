import provision_agent as pa


def test_folder_name_matches_agent_layout():
    assert pa.connector_folder("whois-rdap", "1.0.2") == "whois-rdap_1_0_2"


def test_commands_are_the_installers_connector_steps():
    cmds = pa.add_connectors_commands("/tmp/fsoc-prov.abcdef12/connectors.json",
                                      [{"name": "whois-rdap", "version": "1.0.2"}])
    assert "manage.py install_connector --connectors_path '/tmp/fsoc-prov.abcdef12/connectors.json'" in cmds[1]
    assert cmds[1].count("sudo -u fortisoar") == 1
    assert "whois-rdap_1_0_2/requirements.txt" in cmds[2]
    assert all("installer" not in c and ".bin" not in c for c in cmds)


def test_names_are_quoted():
    cmds = pa.add_connectors_commands("/tmp/x;rm -rf /", [{"name": "a b", "version": "1.0"}])
    assert "'/tmp/x;rm -rf /'" in cmds[0]
    assert "'/opt/cyops/configs/integrations/connectors/a b_1_0/requirements.txt'" in cmds[2]
