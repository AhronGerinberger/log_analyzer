from reader import return_log_list

def return_external_port():
    fool_log_lst = return_log_list("network_traffic.log")
    return [ip[1] for ip in fool_log_lst if ip[3] == "3389" or ip[3] == "23" or ip[3] == "22"]


def filter_by_size():
    fool_log_lst = return_log_list("network_traffic.log")
    return [ip for ip in fool_log_lst if int(ip[5]) >= 5000]


def traffic_labeling():
    fool_log_lst = return_log_list("network_traffic.log")
    return [ip + ["LARGE"] if int(ip[5]) >= 5000 else ip + ["NORMAL"] for ip in fool_log_lst]

def Check_by_hours():
    fool_loog = return_log_list("network_traffic.log")
    return [ip + ["NIGHT ACTIVITY"] for ip in fool_loog if int(ip[0][11]) ==0 and int(ip[0][12]) < 6]
