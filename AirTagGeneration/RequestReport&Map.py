#!/usr/bin/env python3
import argparse
import base64
import datetime
import glob
import json
import os
import sqlite3
import struct
import sys
import requests
import subprocess
from Decryptor import Decryptor
from cores.pypush_gsa_icloud import icloud_login_mobileme, generate_anisette_headers
from cores.secure_storage import ensure_private_directory, protect_private_file, write_private_json
script_name = 'advanced_map_loc.py'


def decode_tag(data):
    latitude = struct.unpack(">i", data[0:4])[0] / 10000000.0
    longitude = struct.unpack(">i", data[4:8])[0] / 10000000.0
    confidence = int.from_bytes(data[8:9], "big")
    status = int.from_bytes(data[9:10], "big")
    return {'lat': latitude, 'lon': longitude, 'conf': confidence, 'status': status}

def getAuth(regenerate=False, second_factor='sms'):
    CONFIG_PATH = os.path.dirname(os.path.realpath(__file__)) + "/keys/auth.json"
    ensure_private_directory(os.path.dirname(CONFIG_PATH))
    if os.path.exists(CONFIG_PATH) and not regenerate:
        protect_private_file(CONFIG_PATH)
        with open(CONFIG_PATH, "r") as f:
            j = json.load(f)
    else:
        mobileme = icloud_login_mobileme(second_factor=second_factor)
        j = {'dsid': mobileme['dsid'],
             'searchPartyToken': mobileme['delegates']['com.apple.mobileme']['service-data']['tokens']['searchPartyToken']}
        write_private_json(CONFIG_PATH, j)
    return (j['dsid'], j['searchPartyToken'])

if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser()
        parser.add_argument('-H', '--hours', help='only show reports not older than these hours', type=int, default=24)
        parser.add_argument('-p', '--prefix', help='only use keyfiles starting with this prefix', default='')
        parser.add_argument('-r', '--regen', help='regenerate search-party-token', action='store_true')
        parser.add_argument('-t', '--trusteddevice', help='use trusted device for 2FA instead of SMS', action='store_true')
        args = parser.parse_args()

        reports_db_path = os.path.dirname(os.path.realpath(__file__)) + '/keys/reports.db'
        ensure_private_directory(os.path.dirname(reports_db_path))
        sq3db = sqlite3.connect(reports_db_path)
        protect_private_file(reports_db_path)
        sq3 = sq3db.cursor()

        privkeys = {}
        names = {}
        for keyfile in glob.glob(os.path.dirname(os.path.realpath(__file__)) + '/keys/' + args.prefix + '*.keys'):
            protect_private_file(keyfile)
            with open(keyfile) as f:
                hashed_adv = priv = ''
                name = os.path.basename(keyfile)[len(args.prefix):-5]
                for line in f:
                    key = line.rstrip('\n').split(': ')
                    if key[0] == 'Private key':
                        priv = key[1]
                    elif key[0] == 'Hashed adv key':
                        hashed_adv = key[1]
                if priv and hashed_adv:
                    privkeys[hashed_adv] = priv
                    names[hashed_adv] = name
                else:
                    print(f"Couldn't find key pair in {keyfile}")

        unixEpoch = int(datetime.datetime.now().timestamp())
        startdate = unixEpoch - (60 * 60 * args.hours)
        data = {"search": [{"startDate": startdate * 1000, "endDate": unixEpoch * 1000, "ids": list(names.keys())}]}

        r = requests.post("https://gateway.icloud.com/acsnservice/fetch",
                          auth=getAuth(regenerate=args.regen,
                                       second_factor='trusted_device' if args.trusteddevice else 'sms'),
                          headers=generate_anisette_headers(),
                          json=data,
                          timeout=30)
        r.raise_for_status()
        res = r.json()['results']
        print(f'{r.status_code}: {len(res)} reports received.')
        ordered = []
        found = set()
        sq3.execute('''CREATE TABLE IF NOT EXISTS reports (
        id_short TEXT, timestamp INTEGER, datePublished INTEGER, payload TEXT, 
        id TEXT, statusCode INTEGER, lat TEXT, lon TEXT, conf INTEGER
, PRIMARY KEY(id_short,timestamp));''')

        for report in res:
            priv = int.from_bytes(base64.b64decode(privkeys[report['id']]), byteorder='big')
            data = base64.b64decode(report['payload'])
            timestamp = int.from_bytes(data[0:4], 'big') + 978307200

            if timestamp >= startdate:
                decryptor = Decryptor(data, priv)
                decrypted = decryptor.Decrypt()
                tag = decode_tag(decrypted)
                tag['timestamp'] = timestamp
                tag['isodatetime'] = datetime.datetime.fromtimestamp(timestamp).isoformat()
                tag['key'] = names[report['id']]
                tag['goog'] = 'https://maps.google.com/maps?q=' + str(tag['lat']) + ',' + str(tag['lon'])
                found.add(tag['key'])
                ordered.append(tag)

                # SQL Injection Mitigation
                query = "INSERT OR REPLACE INTO reports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                # Apple may omit optional report metadata such as datePublished/statusCode.
                # Keep the successfully decrypted report and store NULL for missing metadata.
                parameters = (names[report['id']], timestamp, report.get('datePublished'), report['payload'], report['id'],
                              report.get('statusCode'), str(tag['lat']), str(tag['lon']), tag['conf'])
                sq3.execute(query, parameters)

        print(f'{len(ordered)} reports used.')
        ordered.sort(key=lambda item: item.get('timestamp'))
        for rep in ordered: 
            print(rep)
        print(f'found:   {list(found)}')
        print(f'missing: {[key for key in names.values() if key not in found]}')

        res = json.loads(r.content.decode())['results']
        if r.status_code == 200 and len(res) == 0:
            print()
            print("No reports have been uploaded yet. Bring your Flipper to a more populated area and try again.")
            print("For best results, lower the interval to 1 second and increase power to 6 dBm.")
            print("This is not an error! Just be patient or check to make sure the correct .key file is being used.")
            print()
        else:
            print("Reports have been successfully retrieved.")
            # Exporting the processed data to a JSON file
            write_private_json("data.json", ordered, indent=4)
            
            print("Data has been successfully exported to 'data.json'.")

            result = subprocess.run([sys.executable, script_name], capture_output=True, text=True)
            if result.returncode == 0:
                print("Script ran successfully!")
                print("Output:", result.stdout)
            else:
                print("Script encountered an error.")
                print("Error:", result.stderr)
                
        sq3db.commit()
        sq3db.close()
        
    except Exception as e:
        if str(e) == "AuthenticationError":
            print("Authentication failed. Please check your Apple ID credentials.")
        else:
            print(e)
