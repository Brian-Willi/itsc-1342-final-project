# Brian Willi - Final Project (Incident Response CTF)
import urllib.request
import json
import re
import csv
import io
import base64
import hashlib
from datetime import datetime

# Instructor's public evidence repository (Raw URL)
REPO_BASE_URL = "https://raw.githubusercontent.com/profdan-dc/final-project/main/itsc-1342-cc/"


class IncidentInvestigator:
    def __init__(self, repo_base_url, analyst_badge_id):
        self.repo_base_url = repo_base_url.rstrip("/") + "/"
        self.analyst_badge_id = str(analyst_badge_id).strip()

    def fetch_file(self, filename):
        """Helper method: downloads and returns the raw text of a file from the evidence repo."""
        url = self.repo_base_url + filename
        with urllib.request.urlopen(url) as response:
            return response.read().decode("utf-8")

    def stage1_find_user(self):
        """
        70% Milestone:
        1. Fetch 'network_capture.json' using self.fetch_file() and parse it as JSON.
        2. Use RegEx to locate all leaked SSH keys (ssh-rsa ...).
        3. Filter for the key belonging to the '@sec-ops.local' domain.
        4. Return ONLY the username portion (before the '@').
        """

        #Fetches the network_capture.json file and parses it.
        #Note: Professor's file in the github is 'network_capture..json' Why?
        data_breach = self.fetch_file("network_capture..json")
        data = json.loads(data_breach)


        #Loop repeats for each object in the json file
        for frame in data:

            #Scans each line for leaked SSH keys
            session = frame["raw_stream"]
            keys = re.findall(r"ssh-rsa.+", session)

            #For each key, narrows the search down to find the @sec-ops.local domain
            for key in keys:

                #Finds the username and domain then splits the string into two groups
                users = re.search(r"(\S+)(@sec-ops\.local)", key)

                if bool(users) == True:

                    #Stores the username from the users string and returns it.
                    username = users.group(1)
                    return username
            
        raise ValueError("No compromised users.")

    def stage2_decode_event(self, username):
        """
        80% Milestone:
        1. Fetch 'user_sessions.csv' using self.fetch_file() and parse it with csv.DictReader(io.StringIO(...)).
        2. Collect all rows belonging to `username` into a list.
        3. Use datetime.strptime() to find the MOST RECENT session for that user.
        4. Base64-decode that session's encoded token and return the decoded Event ID string.
        """

        #Fetches the user_sessions.csv file and parses it
        data = self.fetch_file("user_sessions.csv")
        num_rows = csv.DictReader(io.StringIO(data))

        #Empty list for later use
        sessions = []

        #Searches for a username and appends it to the sessions list
        for row in num_rows:

            if username == row["acct_handle"]:

                sessions.append(row)

        #Creates a timestamp object using datetime
        def timestamp(session):

            return datetime.strptime(session["login_ts"], "%Y-%m-%d %H:%M:%S")

        if bool(sessions) == False:

            raise ValueError("No sessions found.")

        #Determines which timestamp is the latest one using the max() function then returns the value of it
        latest = max(sessions, key=timestamp)
        return base64.b64decode(latest["b64_blob"], validate=True).decode("utf-8")


    def stage3_parse_log(self, event_id):
        """
        90% Milestone:
        1. Fetch 'auth_server.log' using self.fetch_file().
        2. Find the log line containing `event_id`.
        3. Extract the payload_id value (e.g., EXFIL_KEY_...) from that line.
        4. Extract the log's timestamp and reformat it to 'YYYY-MM-DD' using datetime.
        5. Return a tuple: (secret_key, clean_date)
        """

        #Fetches the auth_server.log file
        data = self.fetch_file("auth_server.log")

        for line in data.splitlines():

            #Checks the current line for 'event_id'
            if event_id in line:

                #Finds the payload ID in the current line and stores it
                payload_match = re.search(r"(payload_id=)(\S+)", line)
                payload_id = payload_match.group(2)

                #Finds the timestamp of the current line and stores iti
                timestamp_match = re.search(r"^\[([^\]]+)\]", line)
                timestamp = timestamp_match.group(1)

                #Formats the timestamp into YYYY-MM-DD
                date = datetime.strptime(timestamp, "%b %d %Y %H:%M:%S")
                date_format = date.strftime("%Y-%M-%d")

                #Returns the payload ID and timestamp properly formatted
                return payload_id, date_format
        
        raise ValueError("Event ID not found.")

    def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
        """
        100% Milestone:
        1. Combine the evidence into a single pipe-delimited string:
           f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        2. Return the lowercase SHA-256 hex digest of that string.
        """

        #Combines all the evidence parameters into a pipe-delimited string, encrypts it, then stores the encrypted hash in an object to be returned later.
        evidence = f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        flag = hashlib.sha256(evidence.encode("utf-8")).hexdigest()
        return flag


if __name__ == "__main__":
    # Chain of Custody: Replace "000000" with your college CWID before generating your final report!
    my_badge_id = "100510909"

    inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
    user = inv.stage1_find_user()
    evt = inv.stage2_decode_event(user)
    secret, date_str = inv.stage3_parse_log(evt)
    final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)

    print(f"Analyst Badge ID : {my_badge_id}")
    print(f"Compromised User : {user}")
    print(f"Event Reference  : {evt}")
    print(f"Exfiltrated Key  : {secret} (Date: {date_str})")
    print(f"FINAL SHA256 FLAG: {final_flag}")