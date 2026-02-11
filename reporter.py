from reader import return_log_list

def Counting_inquiries_by_ip():
    """
    מחזיר מילון של מספר הפניות של כל ip
    :return:
    """
    fool_log = return_log_list("network_traffic.log")
    ips = [r[1] for r in fool_log]
    return {ip : ips.count(ip) for ip in set(ips)}

def Port_to_protocol_mapping():
    fool_log = return_log_list("network_traffic.log")
    return {port[3] : port[4] for port in fool_log}
