import ipaddress

KNOWN_HOSTS = {"WS-014", "WS-021", "SRV-02", "SRV-09", "DC-01", "GW-01"}
KNOWN_ACCOUNTS = {"jdoe", "backup", "administrator"}

PROTECTED_HOSTS = {"DC-01", "DC-02", "GW-01"}                  # contrôleurs de domaine
PROTECTED_ACCOUNTS = {"administrator", "krbtgt"}
PROTECTED_NETWORKS = [ipaddress.ip_network("10.0.255.0/24")]  # plage d'administration
PROTECTED_IPS = {ipaddress.ip_address("10.0.0.1")}            # passerelle / DC