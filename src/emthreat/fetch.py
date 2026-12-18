'''
fetch.py

This library handles fetching information from online, downloading databses, etc.
It also contains generic functions for interacting with data. 
'''
import json
import requests

ID = "YOUR PHISHTANK ID"

## Testing these functions in 1.2
# Downloads fresh database (either CSV or JSON) from PhishTank.
def download_new_database(filetype, filename):
    # Headers to append to any request.
    headers = {"user-agent": "phishtank/" + str(ID)}
    # Fetches recently reported phishing sites.
    print("Warning: Use web crawling responsibly and ensure you enter your Phishtank ID.")
    url = "http://data.phishtank.com/data/online-valid" + str(filetype)
    r = requests.get(url, headers=headers)
    if r.status_code == 200:
        with open(filename, "wb") as file:
            file.write(r.content)
    else:
        print("Unable to download a new database. Have you used up your daily downloads?")

# Generic function to loop over a file and save the URLs to a new array.
def loop_data(file, entries, csv):
    urls = []
    for count, value in enumerate(file):
        if entries is not None and count == entries:
            break
        # If we have a CSV, split on commas.
        # PhishTank's CSV's have URLs in the 2nd column.
        if csv:
            columns = value.split(",")
            if len(columns) > 1:
                urls.append(columns[1])
        # Else append normally.
        else:
            value = value.strip()
            if value:
                urls.append(value)
    return urls

# Function to open a database based on the file type.
# entries=None reads every URL in the file.
def open_database(db, entries, filetype):
    urls = []
    with open(db) as file:
        if filetype == "json":
            data = json.load(file)
            # Append data from JSON to the URLs array.
            limit = len(data) if entries is None else min(entries, len(data))
            for url in range(limit):
                urls.append(data[url]['url'])
        elif filetype == "csv":
            urls = loop_data(file, entries, True)
        else:
            # Otherwise append normally.
            urls = loop_data(file, entries, False) 
    return urls