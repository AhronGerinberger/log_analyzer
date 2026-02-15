from reader import return_log_list
from analyzer import *
from chexks import *
def Counting_inquiries_by_ip():
    """
    מחזיר מילון של מספר הפניות של כל ip

    """
    fool_log = return_log_list("network_traffic.log")
    ips = [r[1] for r in fool_log]
    return {ip : ips.count(ip) for ip in set(ips)}

def Port_to_protocol_mapping():
    fool_log = return_log_list("network_traffic.log")
    return {port[3] : port[4] for port in fool_log}


def dict_of_types_of_suspicions():
    fool_log = return_log_list("network_traffic.log")
    external_ips = return_external_ip()
    sensitive_ports = return_external_port()
    sensitive_size = filter_by_size()
    sensitive_hour = Check_by_hours()
    new = {}

    for i in fool_log:
        list_tmp = []
        key = i[1]

        if key in external_ips:
            list_tmp.append("EXTERNAL IP")

        if key in sensitive_ports:
            list_tmp.append("PORT SENSITIVE")

        if key in sensitive_size:
            list_tmp.append("LARGE PACKET")

        if key in sensitive_hour:
            list_tmp.append("NIGHT ACTIVITY")

        new[key] = list_tmp
    return new

def dict_more_than_2_sus():
    dict_suspicion = dict_of_types_of_suspicions()

    return {key:value for key,value in dict_suspicion.items() if len(value) > 2}

def only_hours():
    fool_loog = return_log_list("network_traffic.log")
    return list(map(lambda x: x[0][11:13],fool_loog))

def Package_size_conversion():
    fool_loog = return_log_list("network_traffic.log")
    return list(map(lambda x: round(int(x[5])/1024 ,1), fool_loog))

def Filter_rows_by_port():
    fool_loog = return_log_list("network_traffic.log")
    return list(filter(lambda x: x[3] == "23" or x[3]=="22" or x[3]=="3389",fool_loog))

def Night_activity_filtering():
    fool_loog = return_log_list("network_traffic.log")
    return list(filter(lambda x: int(x[0][11]) ==0 and int(x[0][12]) < 6, fool_loog))

def Suspicion_Checker_Dict():
    ip = return_external_ip()
    port = return_external_port()
    large_p = filter_by_size()
    night = Check_by_hours()
    suspicion_checks = {"EXTERNAL IP": lambda x: x[1] in ip,
                        "SENSITIVE PORT":lambda x : x[1] in port,
                        "LARGE PACKET":lambda x: x[1] in large_p,
                        "NIGHT ACTIVITY":lambda x: x[1] in night}
    return suspicion_checks


def apply_checks_to_row(row,suspicion_checks):

    suspicions_found = list(filter(lambda k: suspicion_checks[k](row),suspicion_checks))
    return suspicions_found

def Processing_the_entire_log():
    fool_loog = return_log_list("network_traffic.log")
    checks = Suspicion_Checker_Dict()
    inspection_log = map(lambda r: apply_checks_to_row(r,checks),fool_loog)
    final_alerts = list(filter(lambda x: len(x) > 0, inspection_log))
    return final_alerts




