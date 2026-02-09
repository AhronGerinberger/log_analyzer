import csv


def return_log_list(path):
    with open(path,"r")as f:

        return [log for log in csv.reader(f)]



