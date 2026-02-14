from reader import return_log_list

def return_external_ip():
    fool_log_lst = return_log_list("network_traffic.log")
    return [ip[1] for ip in fool_log_lst if not (ip[1].startswith( "192.168") or ip[1].startswith("10"))]

