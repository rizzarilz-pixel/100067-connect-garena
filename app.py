from flask import Flask, request, jsonify
import hmac
import hashlib
import requests
import string
import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import json
from protobuf_decoder.protobuf_decoder import Parser
import codecs
import time
from datetime import datetime
import urllib3
import base64
import concurrent.futures
import threading
import os

# Disable only the InsecureRequestWarning
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ---------------- KEYS ---------------- #
hex_key = "32656534343831396539623435393838343531343130363762323831363231383734643064356437616639643866376530306331653534373135623764316533"
key = bytes.fromhex(hex_key)

REGION_LANG = {"ME": "ar","IND": "hi","ID": "id","VN": "vi","TH": "th","BD": "bn","PK": "ur","TW": "zh","EU": "en","RU": "ru","NA": "en","SAC": "es","BR": "pt","CIS": "ru"}
REGION_URLS = {
    "IND": "https://client.ind.freefiremobile.com/",
    "ID": "https://clientbp.ggblueshark.com/",
    "BR": "https://client.us.freefiremobile.com/",
    "ME": "https://clientbp.common.ggbluefox.com/",
    "VN": "https://clientbp.ggblueshark.com/",
    "TH": "https://clientbp.common.ggbluefox.com/",
    "RU": "https://clientbp.ggblueshark.com/",
    "BD": "https://clientbp.ggblueshark.com/",
    "PK": "https://clientbp.ggblueshark.com/",
    "SG": "https://clientbp.ggblueshark.com/",
    "NA": "https://client.us.freefiremobile.com/",
    "SAC": "https://client.us.freefiremobile.com/",
    "EU": "https://clientbp.ggblueshark.com/",
    "TW": "https://clientbp.ggblueshark.com/",
    "CIS": "https://clientbp.ggblueshark.com/"
}

def get_region(language_code: str) -> str:
    return REGION_LANG.get(language_code)

def get_region_url(region_code: str) -> str:
    return REGION_URLS.get(region_code, None)

# Thread-local storage for requests
thread_local = threading.local()

def get_session():
    if not hasattr(thread_local, "session"):
        thread_local.session = requests.Session()
        # Add retry mechanism
        from requests.adapters import HTTPAdapter
        from urllib3.util.retry import Retry
        
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
        )
        adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=200, pool_maxsize=200)
        thread_local.session.mount("http://", adapter)
        thread_local.session.mount("https://", adapter)
        
    return thread_local.session

# ---------------- PROTOBUF ENCODING ---------------- #
def EnC_Vr(N):
    H = []
    while True:
        BesTo = N & 0x7F
        N >>= 7
        if N: BesTo |= 0x80
        H.append(BesTo)
        if not N: break
    return bytes(H)

def CrEaTe_VarianT(field_number, value):
    field_header = (field_number << 3) | 0
    return EnC_Vr(field_header) + EnC_Vr(value)

def CrEaTe_LenGTh(field_number, value):
    field_header = (field_number << 3) | 2
    encoded_value = value.encode() if isinstance(value, str) else value
    return EnC_Vr(field_header) + EnC_Vr(len(encoded_value)) + encoded_value

def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            nested_packet = CrEaTe_ProTo(value)
            packet.extend(CrEaTe_LenGTh(field, nested_packet))
        elif isinstance(value, int):
            packet.extend(CrEaTe_VarianT(field, value))
        elif isinstance(value, str) or isinstance(value, bytes):
            packet.extend(CrEaTe_LenGTh(field, value))
    return packet

# ---------------- AES ENCRYPTION ---------------- #
def E_AEs(Pc):
    Z = bytes.fromhex(Pc)
    key_bytes = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
    iv = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
    K = AES.new(key_bytes, AES.MODE_CBC, iv)
    R = K.encrypt(pad(Z, AES.block_size))
    return bytes.fromhex(R.hex())

def encrypt_api(plain_text):
    plain_text = bytes.fromhex(plain_text)
    key_bytes = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
    iv = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    cipher_text = cipher.encrypt(pad(plain_text, AES.block_size))
    return cipher_text.hex()

# ---------------- NAME / PASSWORD ---------------- #
def generate_random_name(name_prefix):
    characters = string.ascii_letters + string.digits
    return name_prefix + ''.join(random.choice(characters) for _ in range(6)).upper()

def generate_custom_password(password_prefix="XXSZA"):
    characters = string.ascii_letters + string.digits
    random_part = ''.join(random.choice(characters) for _ in range(9)).upper()
    return f"{password_prefix}{random_part}"

# ---------------- Account creation (register/token) ---------------- #
def create_single_account(args):
    name_prefix, region, password_prefix = args
    max_retries = 5
    for attempt in range(max_retries):
        try:
            result = create_acc(region, name_prefix, password_prefix)
            if result and result.get('uid') and result.get('status') == "success":
                return result
            time.sleep(1)
        except Exception as e:
            time.sleep(1)
    return None

def create_acc(region, name_prefix, password_prefix):
    """
    Complete account creation flow - updated with new API
    """
    password = generate_custom_password(password_prefix)
    session = get_session()
    
    # Step 1: Guest Register - Updated API endpoint
    url = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
    payload = {
        "app_id": 100067,
        "client_type": 2,
        "password": password,
        "source": 2
    }
    
    headers = {
        "User-Agent": "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 12;en;US;)",
        "Accept": "application/json",
        "Content-Type": "application/json; charset=utf-8",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive"
    }

    try:
        response = session.post(url, headers=headers, json=payload, timeout=30)
        resp_json = response.json()
        uid = resp_json.get('data', {}).get('uid')
        if not uid:
            return None
        return token(uid, password, region, name_prefix)
    except Exception as e:
        return None

def token(uid, password, region, name_prefix):
    # Step 2: Token Grant
    session = get_session()
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "Host": "100067.connect.garena.com",
        "User-Agent": "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 12;en;US;)",
    }

    body = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": key,
        "client_id": "100067"
    }

    try:
        response = session.post(url, headers=headers, data=body, timeout=30)
        resp_json = response.json()
        open_id = resp_json.get('open_id')
        access_token = resp_json.get("access_token")

        if not open_id or not access_token:
            return None

        result = encode_string(open_id)
        field = to_unicode_escaped(result['field_14'])
        field = codecs.decode(field, 'unicode_escape').encode('latin1')

        return Major_Regsiter(access_token, open_id, field, uid, password, region, name_prefix)
    except Exception as e:
        return None

# ---------------- Encode helpers ---------------- #
def encode_string(original):
    keystream = [
        0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,
        0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,
        0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,
        0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30
    ]
    encoded = ""
    for i in range(len(original)):
        orig_byte = ord(original[i])
        key_byte = keystream[i % len(keystream)]
        result_byte = orig_byte ^ key_byte
        encoded += chr(result_byte)
    return {"open_id": original, "field_14": encoded}

def to_unicode_escaped(s):
    return ''.join(c if 32 <= ord(c) <= 126 else f'\\u{ord(c):04x}' for c in s)

# ---------------- Major register -> login flow ---------------- #
def Major_Regsiter(access_token, open_id, field, uid, password, region, name_prefix):
    # Step 3: Major Register
    session = get_session()
    
    # Determine URL based on region
    if region.upper() in ["ME", "TH"]:
        url = "https://loginbp.common.ggbluefox.com/MajorRegister"
    else:
        url = "https://loginbp.ggblueshark.com/MajorRegister"
    
    internal_name = generate_random_name(name_prefix)

    headers = {
        "Accept-Encoding": "gzip",
        "Authorization": "Bearer",
        "Connection": "Keep-Alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "Expect": "100-continue",
        "Host": "loginbp.ggblueshark.com",
        "ReleaseVersion": "OB53",
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005DA Build/PI)",
        "X-GA": "v1 1",
        "X-Unity-Version": "2018.4.11f1"
    }

    lang = get_region(region) or "en"
    payload = {
        1: internal_name,
        2: access_token,
        3: open_id,
        5: 102000007,
        6: 4,
        7: 1,
        13: 1,
        14: field,
        15: lang,
        16: 1,
        17: 1
    }

    try:
        payload_hex = CrEaTe_ProTo(payload).hex()
        payload_enc = E_AEs(payload_hex).hex()
        body = bytes.fromhex(payload_enc)
        response = session.post(url, headers=headers, data=body, verify=False, timeout=30)
        
        # Step 4: Proceed to Login
        return login(uid, password, access_token, open_id, response.content.hex(), response.status_code, internal_name, region)
    except Exception as e:
        return None

def chooseregion(data_bytes, jwt_token, region):
    # Determine URL based on region
    if region.upper() in ["ME", "TH"]:
        url = "https://loginbp.common.ggbluefox.com/ChooseRegion"
    else:
        url = "https://loginbp.ggblueshark.com/ChooseRegion"
    
    headers = {
        'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 12; M2101K7AG Build/SKQ1.210908.001)",
        'Connection': "Keep-Alive",
        'Accept-Encoding': "gzip",
        'Content-Type': "application/x-www-form-urlencoded",
        'Expect': "100-continue",
        'Authorization': f"Bearer {jwt_token}",
        'X-Unity-Version': "2018.4.11f1",
        'X-GA': "v1 1",
        'ReleaseVersion': "OB53"
    }
    try:
        session = get_session()
        response = session.post(url, data=data_bytes, headers=headers, verify=False, timeout=30)
        return response.status_code
    except Exception:
        return None

def login(uid, password, access_token, open_id, response_hex, status_code, name, region):
    # Step 4: Major Login
    lang = get_region(region) or "en"
    lang_b = lang.encode("ascii")
    
    # Determine URL based on region
    if region.upper() in ["ME", "TH"]:
        URL = "https://loginbp.common.ggbluefox.com/MajorLogin"
    else:
        URL = "https://loginbp.ggblueshark.com/MajorLogin"
    
    headers = {
        "Accept-Encoding": "gzip",
        "Authorization": "Bearer",
        "Connection": "Keep-Alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "Expect": "100-continue",
        "Host": "loginbp.ggblueshark.com",
        "ReleaseVersion": "OB53",
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005DA Build/PI)",
        "X-GA": "v1 1",
        "X-Unity-Version": "2018.4.11f1"
    }

    # Payload template
    payload = b'\x1a\x132025-08-30 05:19:21"\tfree fire(\x01:\x081.114.13B2Android OS 9 / API-28 (PI/rel.cjw.20220518.114133)J\x08HandheldR\nATM MobilsZ\x04WIFI`\xb6\nh\xee\x05r\x03300z\x1fARMv7 VFPv3 NEON VMH | 2400 | 2\x80\x01\xc9\x0f\x8a\x01\x0fAdreno (TM) 640\x92\x01\rOpenGL ES 3.2\x9a\x01+Google|dfa4ab4b-9dc4-454e-8065-e70c733fa53f\xa2\x01\x0e105.235.139.91\xaa\x01\x02' + lang_b + b'\xb2\x01 1d8ec0240ede109973f3321b9354b44d\xba\x01\x014\xc2\x01\x08Handheld\xca\x01\x10Asus ASUS_I005DA\xea\x01@afcfbf13334be42036e4f742c80b956344bed760ac91b3aff9b607a610ab4390\xf0\x01\x01\xca\x02\nATM Mobils\xd2\x02\x04WIFI\xca\x03 7428b253defc164018c604a1ebbfebdf\xe0\x03\xa8\x81\x02\xe8\x03\xf6\xe5\x01\xf0\x03\xaf\x13\xf8\x03\x84\x07\x80\x04\xe7\xf0\x01\x88\x04\xa8\x81\x02\x90\x04\xe7\xf0\x01\x98\x04\xa8\x81\x02\xc8\x04\x01\xd2\x04=/data/app/com.dts.freefireth-PdeDnOilCSFn37p1AH_FLg==/lib/arm\xe0\x04\x01\xea\x04_2087f61c19f57f2af4e7feff0b24d9d9|/data/app/com.dts.freefireth-PdeDnOilCSFn37p1AH_FLg==/base.apk\xf0\x04\x03\xf8\x04\x01\x8a\x05\x0232\x9a\x05\n2019118692\xb2\x05\tOpenGLES2\xb8\x05\xff\x7f\xc0\x05\x04\xe0\x05\xf3F\xea\x05\x07android\xf2\x05pKqsHT5ZLWrYljNb5Vqh//yFRlaPHSO9NWSQsVvOmdhEEn7W+VHNUK+Q+fduA3ptNrGB0Ll0LRz3WW0jOwesLj6aiU7sZ40p8BfUE/FI/jzSTwRe2\xf8\x05\xfb\xe4\x06\x88\x06\x01\x90\x06\x01\x9a\x06\x014\xa2\x06\x014\xb2\x06"GQ@O\x00\x0e^\x00D\x06UA\x0ePM\r\x13hZ\x07T\x06\x0cm\\V\x0ejYV;\x0bU5'
    data = payload
    try:
        data = data.replace(b'afcfbf13334be42036e4f742c80b956344bed760ac91b3aff9b607a610ab4390', access_token.encode())
        data = data.replace(b'1d8ec0240ede109973f3321b9354b44d', open_id.encode())
    except Exception:
        pass

    d = encrypt_api(data.hex())
    Final_Payload = bytes.fromhex(d)

    try:
        session = get_session()
        RESPONSE = session.post(URL, headers=headers, data=Final_Payload, verify=False, timeout=30)
    except Exception:
        return None

    # If login successful, extract JWT token and proceed to GetLoginData
    if RESPONSE.status_code == 200:
        if len(RESPONSE.text) < 10:
            return None

        # Try extract embedded JWT token substring
        try:
            start_idx = RESPONSE.text.find("eyJhbGci")
            if start_idx != -1:
                BASE64_TOKEN = RESPONSE.text[start_idx:-1]
                second_dot_index = BASE64_TOKEN.find(".", BASE64_TOKEN.find(".") + 1)
                time.sleep(0.2)
                if second_dot_index != -1:
                    BASE64_TOKEN = BASE64_TOKEN[:second_dot_index+44]
                
                # Decode JWT to extract account_id
                try:
                    jwt_parts = BASE64_TOKEN.split('.')
                    if len(jwt_parts) >= 2:
                        payload_part = jwt_parts[1]
                        padding = 4 - len(payload_part) % 4
                        if padding != 4:
                            payload_part += '=' * padding
                        decoded_jwt = base64.urlsafe_b64decode(payload_part)
                        jwt_data = json.loads(decoded_jwt)
                        account_id = jwt_data.get('account_id', jwt_data.get('external_id', 'N/A'))
                    else:
                        account_id = "N/A"
                except:
                    account_id = "N/A"
                
                dat = GET_PAYLOAD_BY_DATA(BASE64_TOKEN, access_token, 1, response_hex, status_code, name, uid, password, region)
                
                # If region is not BR, force region bind
                if dat and region.upper() != "BR":
                    try:
                        force_region_bind(region, BASE64_TOKEN)
                    except:
                        pass
                
                # Add account_id to the result if not already present
                if dat and dat.get('account_id') == 'N/A' and account_id != 'N/A':
                    dat['account_id'] = str(account_id)
                
                return dat
        except Exception:
            pass

    return None

def force_region_bind(region, jwt_token):
    """Force region binding for non-BR regions"""
    try:
        # Determine URL based on region
        if region.upper() in ["ME", "TH"]:
            url = "https://loginbp.common.ggbluefox.com/ChooseRegion"
        else:
            url = "https://loginbp.ggblueshark.com/ChooseRegion"
        
        region_code = "RU" if region.upper() == "CIS" else region.upper()
        proto_data = CrEaTe_ProTo({1: region_code})
        encrypted_data = encrypt_api(proto_data.hex())
        payload = bytes.fromhex(encrypted_data)
        
        headers = {
            'Content-Type': "application/x-www-form-urlencoded",
            'Authorization': f"Bearer {jwt_token}",
            'X-Unity-Version': "2018.4.11f1",
            'X-GA': "v1 1",
            'ReleaseVersion': "OB53",
            'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005DA Build/PI)",
        }
        
        session = get_session()
        session.post(url, data=payload, headers=headers, verify=False, timeout=30)
    except:
        pass

# ---------------- Protobuf parse helpers ---------------- #
def parse_results(parsed_results):
    result_dict = {}
    for result in parsed_results:
        field_data = {}
        field_data['wire_type'] = result.wire_type
        if result.wire_type == "varint":
            field_data['data'] = result.data
        if result.wire_type == "string":
            field_data['data'] = result.data
        if result.wire_type == "bytes":
            field_data['data'] = result.data
        elif result.wire_type == 'length_delimited':
            field_data["data"] = parse_results(result.data.results)
        result_dict[result.field] = field_data
    return result_dict

def get_available_room(input_text):
    try:
        parsed_results = Parser().parse(input_text)
        parsed_results_objects = parsed_results
        parsed_results_dict = parse_results(parsed_results_objects)
        json_data = json.dumps(parsed_results_dict)
        return json_data
    except Exception as e:
        return None

# ---------------- GET LOGIN DATA ---------------- #
def GET_LOGIN_DATA(JWT_TOKEN, PAYLOAD, region):
    link = get_region_url(region)
    if not link:
        link = "https://clientbp.ggblueshark.com/"
    url = f"{link}GetLoginData"
    headers = {
        'Expect': '100-continue',
        'Authorization': f'Bearer {JWT_TOKEN}',
        'X-Unity-Version': '2018.4.11f1',
        'X-GA': 'v1 1',
        'ReleaseVersion': 'OB53',
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 10; G011A Build/PI)',
        'Host': 'clientbp.common.ggblueshark.com',
        'Connection': 'close',
        'Accept-Encoding': 'gzip, deflate, br',
    }

    max_retries = 3
    attempt = 0
    while attempt < max_retries:
        try:
            session = get_session()
            response = session.post(url, headers=headers, data=PAYLOAD, verify=False, timeout=20)
            response.raise_for_status()
            x = response.content.hex()
            json_result = get_available_room(x)
            parsed_data = json.loads(json_result) if json_result else None
            return parsed_data
        except requests.RequestException:
            attempt += 1
            time.sleep(2)
    return None

# ---------------- GET_PAYLOAD_BY_DATA (decode JWT payload & craft final payload) ---------------- #
def GET_PAYLOAD_BY_DATA(JWT_TOKEN, NEW_ACCESS_TOKEN, date, response, status_code, name, uid, password, region):
    try:
        token_payload_base64 = JWT_TOKEN.split('.')[1]
        token_payload_base64 += '=' * ((4 - len(token_payload_base64) % 4) % 4)
        decoded_payload = base64.urlsafe_b64decode(token_payload_base64).decode('utf-8')
        decoded_payload = json.loads(decoded_payload)
        NEW_EXTERNAL_ID = decoded_payload.get('external_id', '')
        SIGNATURE_MD5 = decoded_payload.get('signature_md5', '')
        now = datetime.now()
        now = str(now)[:len(str(now))-7]

        PAYLOAD = b':\x071.111.2\xaa\x01\x02ar\xb2\x01 55ed759fcf94f85813e57b2ec8492f5c\xba\x01\x014\xea\x01@6fb7fdef8658fd03174ed551e82b71b21db8187fa0612c8eaf1b63aa687f1eae\x9a\x06\x014\xa2\x06\x014'
        PAYLOAD = PAYLOAD.replace(b"2023-12-24 04:21:34", str(now).encode())
        PAYLOAD = PAYLOAD.replace(b"15f5ba1de5234a2e73cc65b6f34ce4b299db1af616dd1dd8a6f31b147230e5b6", NEW_ACCESS_TOKEN.encode("UTF-8"))
        PAYLOAD = PAYLOAD.replace(b"4666ecda0003f1809655a7a8698573d0", NEW_EXTERNAL_ID.encode("UTF-8"))
        PAYLOAD = PAYLOAD.replace(b"7428b253defc164018c604a1ebbfebdf", SIGNATURE_MD5.encode("UTF-8"))
        PAYLOAD = PAYLOAD.hex()
        PAYLOAD = encrypt_api(PAYLOAD)
        PAYLOAD = bytes.fromhex(PAYLOAD)
        data = GET_LOGIN_DATA(JWT_TOKEN, PAYLOAD, region)
        
        # Extract account_id from the response data
        account_id = "N/A"
        if data:
            # Try to get account_id from various possible locations in response
            account_id = data.get('8', {}).get('data', {}).get('account_id', 'N/A')
            if account_id == "N/A":
                # Try alternative paths
                account_id = data.get('account_id', 'N/A')
                if account_id == "N/A":
                    # Try to get from the decoded JWT payload
                    account_id = decoded_payload.get('account_id', 'N/A')
        
        # Return final account data with success status and all details
        return {
            "uid": uid,
            "password": password,
            "name": name,
            "region": region,
            "account_id": str(account_id),
            "jwt_token": JWT_TOKEN[:50] + "...",  # Truncated for security
            "status": "success",
            "stage": "complete"
        }
    except Exception as e:
        return {
            "uid": uid,
            "password": password,
            "name": name,
            "region": region,
            "account_id": "N/A",
            "status": "success",
            "stage": "partial"
        }

# ---------------- FLASK API ---------------- #
@app.route('/gen', methods=['GET'])
def generate_accounts():
    # Get parameters
    name = request.args.get('name', 'HUSTLER')
    count = request.args.get('count', '1')
    region = request.args.get('region', 'IND')
    password_prefix = request.args.get('password_prefix', 'SPIDER')
    max_workers = request.args.get('max_workers', '10')  # Allow dynamic worker count
    
    # Validate and convert count
    try:
        count = int(count)
        if count < 1:
            count = 1
    except:
        count = 1
    
    # Validate max_workers
    try:
        max_workers = int(max_workers)
        if max_workers < 1:
            max_workers = 10
        if max_workers > 50:  # Cap for stability
            max_workers = 50
    except:
        max_workers = 10
    
    # Validate region
    region = region.upper()
    if region not in REGION_LANG:
        region = "IND"
    
    print(f"Starting creation of {count} accounts for region {region} with name prefix {name}")
    print(f"Using {max_workers} concurrent workers")
    
    # Create accounts with dynamic workers
    results = []
    attempts = 0
    max_total_attempts = count * 5  # Adjust retry limit
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        # Submit all tasks at once
        futures = []
        for i in range(count):
            future = executor.submit(create_single_account, (name, region, password_prefix))
            futures.append(future)
        
        # Process results as they complete
        for future in concurrent.futures.as_completed(futures):
            attempts += 1
            result = future.result()
            if result and result.get('status') == "success":
                results.append(result)
                print(f"Successfully created account {len(results)}/{count}:")
                print(f"  UID: {result['uid']}")
                print(f"  Account ID: {result.get('account_id', 'N/A')}")
                print(f"  Name: {result['name']}")
                print(f"  Password: {result['password']}")
            else:
                print(f"Failed to create account {len(results)+1}/{count}")
    
    # Return response with all account details
    response_data = {
        "success": True,
        "total_requested": count,
        "total_created": len(results),
        "accounts": results,
        "attempts_made": attempts,
        "summary": {
            "created_count": len(results),
            "failed_count": count - len(results),
            "success_rate": f"{(len(results)/count*100):.2f}%" if count > 0 else "0%"
        }
    }
    
    print(f"Completed: Created {len(results)} accounts out of {count} requested")
    return jsonify(response_data)

@app.route('/')
def home():
    return '''
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
    <title>FreeFire Account Generator API</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #0b0a1a;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 1.5rem;
        }

        .api-card {
            max-width: 880px;
            width: 100%;
            background: linear-gradient(145deg, #14132b, #1b1a35);
            border-radius: 2rem;
            padding: 2.5rem 2.8rem;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.7), 0 0 0 1px rgba(255, 215, 0, 0.08);
            color: #eae6ff;
        }

        .header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            flex-wrap: wrap;
            gap: 0.8rem 1.2rem;
            margin-bottom: 0.6rem;
        }

        .header-left {
            display: flex;
            align-items: center;
            gap: 0.8rem;
            flex-wrap: wrap;
        }

        .api-title {
            font-size: 2rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            background: linear-gradient(to right, #fbbf24, #f59e0b);
            -webkit-background-clip: text;
            background-clip: text;
            color: transparent;
        }

        .badge-unlimited {
            background: #fbbf24;
            color: #0b0a1a;
            font-weight: 700;
            font-size: 0.75rem;
            padding: 0.2rem 1rem;
            border-radius: 40px;
            letter-spacing: 0.5px;
            text-transform: uppercase;
            box-shadow: 0 0 12px rgba(251, 191, 36, 0.3);
        }

        .status-badge {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            background: rgba(74, 222, 128, 0.12);
            padding: 0.3rem 1rem 0.3rem 0.8rem;
            border-radius: 40px;
            border: 1px solid rgba(74, 222, 128, 0.2);
            font-size: 0.85rem;
            font-weight: 500;
            color: #86efac;
        }

        .status-dot {
            display: inline-block;
            width: 10px;
            height: 10px;
            background: #4ade80;
            border-radius: 50%;
            animation: pulse-dot 1.8s infinite;
        }

        @keyframes pulse-dot {
            0% { opacity: 0.5; transform: scale(0.9); }
            50% { opacity: 1; transform: scale(1.25); }
            100% { opacity: 0.5; transform: scale(0.9); }
        }

        .subhead {
            font-size: 1rem;
            color: #a8a0d9;
            border-left: 3px solid #fbbf24;
            padding-left: 1rem;
            margin: 0.2rem 0 1.6rem 0;
            font-weight: 350;
        }

        .endpoint-box {
            background: #0e0d21;
            border-radius: 1.2rem;
            padding: 1.2rem 1.6rem;
            border: 1px solid #2e2b5a;
            margin-bottom: 2rem;
            word-break: break-word;
            box-shadow: inset 0 2px 6px rgba(0,0,0,0.4);
        }

        .endpoint-box code {
            color: #fcd34d;
            font-size: 1rem;
            font-weight: 500;
            font-family: 'Fira Code', 'JetBrains Mono', monospace;
        }

        .endpoint-label {
            display: inline-block;
            background: #2e2b5a;
            padding: 0.1rem 0.8rem;
            border-radius: 30px;
            font-size: 0.7rem;
            font-weight: 600;
            letter-spacing: 0.5px;
            color: #c4bcf0;
            margin-bottom: 0.4rem;
        }

        .section-title {
            font-size: 1.1rem;
            font-weight: 600;
            color: #d4caff;
            margin: 1.8rem 0 1rem 0;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            padding-bottom: 0.4rem;
            display: flex;
            align-items: center;
            gap: 0.6rem;
        }

        .param-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem 1.2rem;
        }

        .param-item {
            background: rgba(255, 255, 255, 0.03);
            padding: 0.9rem 1.2rem;
            border-radius: 1rem;
            border-left: 3px solid #fbbf24;
            transition: background 0.15s;
        }

        .param-item:hover {
            background: rgba(255, 255, 255, 0.06);
        }

        .param-name {
            font-weight: 600;
            font-size: 1rem;
            color: #fde68a;
        }

        .param-desc {
            font-size: 0.9rem;
            color: #c4bdf0;
            margin-top: 0.15rem;
            line-height: 1.4;
        }

        .param-default {
            display: inline-block;
            background: rgba(255,255,255,0.05);
            font-size: 0.75rem;
            padding: 0.1rem 0.9rem;
            border-radius: 30px;
            color: #b9b0e0;
            margin-top: 0.3rem;
            border: 1px solid rgba(255,255,255,0.04);
        }

        .param-default strong {
            color: #fcd34d;
            font-weight: 500;
        }

        .param-highlight {
            color: #fbbf24;
            font-weight: 500;
        }

        .region-container {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem 0.6rem;
            margin: 0.2rem 0 0.2rem 0;
        }

        .region-tag {
            background: rgba(251, 191, 36, 0.1);
            border: 1px solid rgba(251, 191, 36, 0.15);
            padding: 0.2rem 1.2rem;
            border-radius: 40px;
            font-size: 0.85rem;
            font-weight: 500;
            color: #fcd34d;
            letter-spacing: 0.3px;
        }

        .note-box {
            background: rgba(251, 191, 36, 0.06);
            border-radius: 1.2rem;
            padding: 1.2rem 1.6rem;
            margin-top: 1.8rem;
            border: 1px solid rgba(251, 191, 36, 0.12);
            display: flex;
            align-items: flex-start;
            gap: 0.8rem;
        }

        .note-icon {
            font-size: 1.3rem;
            line-height: 1.4;
        }

        .note-text {
            font-size: 0.98rem;
            color: #d6cef5;
        }

        .note-text strong {
            color: #fbbf24;
            font-weight: 600;
        }

        .step-badge {
            display: inline-block;
            background: #2e2b5a;
            padding: 0.1rem 0.9rem;
            border-radius: 30px;
            font-size: 0.7rem;
            font-weight: 500;
            color: #c4bcf0;
            margin: 0 0.1rem;
        }

        .footer-meta {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            margin-top: 2.2rem;
            padding-top: 1.2rem;
            border-top: 1px solid rgba(255,255,255,0.05);
            font-size: 0.85rem;
            color: #948bcb;
        }

        .footer-meta span {
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        @media (max-width: 600px) {
            .api-card {
                padding: 1.6rem 1.2rem;
            }
            .api-title {
                font-size: 1.5rem;
            }
            .header {
                flex-direction: column;
                align-items: stretch;
            }
            .status-badge {
                align-self: flex-start;
            }
            .param-grid {
                grid-template-columns: 1fr;
            }
            .endpoint-box code {
                font-size: 0.85rem;
            }
            .note-box {
                flex-direction: column;
                align-items: flex-start;
            }
        }
    </style>
</head>
<body>
    <div class="api-card">

        <div class="header">
            <div class="header-left">
                <span class="api-title">⚡ FreeFire API</span>
                <span class="badge-unlimited">Unlimited</span>
            </div>
            <div class="status-badge">
                <span class="status-dot"></span> API ready
            </div>
        </div>

        <div class="subhead">
            Account Generator — complete creation with ALL steps
        </div>

        <div class="endpoint-box">
            <div class="endpoint-label">📌 ENDPOINT</div>
            <code>/gen?name=NAME&count=COUNT&region=REGION&password_prefix=PREFIX&max_workers=WORKERS</code>
        </div>

        <div class="section-title">📋 Parameters</div>
        <div class="param-grid">
            <div class="param-item">
                <div class="param-name">name</div>
                <div class="param-desc">Name prefix for accounts</div>
                <span class="param-default">default: <strong>HUSTLER</strong></span>
            </div>
            <div class="param-item">
                <div class="param-name">count</div>
                <div class="param-desc">Number of accounts to generate <span class="param-highlight">(no limit)</span></div>
                <span class="param-default">required</span>
            </div>
            <div class="param-item">
                <div class="param-name">region</div>
                <div class="param-desc">Region code</div>
                <span class="param-default">default: <strong>ID</strong></span>
            </div>
            <div class="param-item">
                <div class="param-name">password_prefix</div>
                <div class="param-desc">Password prefix</div>
                <span class="param-default">default: <strong>OMHP</strong></span>
            </div>
            <div class="param-item" style="grid-column: 1 / -1;">
                <div class="param-name">max_workers</div>
                <div class="param-desc">Concurrent workers <span class="param-highlight">(max: 50)</span></div>
                <span class="param-default">default: <strong>10</strong></span>
            </div>
        </div>

        <div class="section-title" style="margin-top: 0.8rem;">🌍 Available Regions</div>
        <div class="region-container">
            <span class="region-tag">IND</span>
            <span class="region-tag">US</span>
            <span class="region-tag">UK</span>
            <span class="region-tag">SG</span>
            <span class="region-tag">BR</span>
            <span class="region-tag">ID</span>
            <span class="region-tag">TH</span>
            <span class="region-tag">VN</span>
            <span class="region-tag">MY</span>
            <span class="region-tag">PH</span>
            <span class="region-tag">PK</span>
            <span class="region-tag">BD</span>
            <span class="region-tag">NG</span>
            <span class="region-tag">EG</span>
            <span class="region-tag">SA</span>
            <span class="region-tag">AE</span>
            <span class="region-tag">TR</span>
            <span class="region-tag">RU</span>
            <span class="region-tag">DE</span>
            <span class="region-tag">FR</span>
        </div>

        <div class="note-box">
            <span class="note-icon">⚡</span>
            <div class="note-text">
                <strong>Complete flow:</strong>
                <span class="step-badge">register</span>
                <span style="color:#7a72a8;">→</span>
                <span class="step-badge">token</span>
                <span style="color:#7a72a8;">→</span>
                <span class="step-badge">major register</span>
                <span style="color:#7a72a8;">→</span>
                <span class="step-badge">major login</span>
                <span style="color:#7a72a8;">→</span>
                <span class="step-badge">getlogindata</span>
            </div>
        </div>

        <div class="footer-meta">
            <span>🔑 <span style="color:#b9b0e0;">unlimited generation</span></span>
            <span>⚙️ <span style="color:#b9b0e0;">max_workers ≤ 50</span></span>
            <span>📡 <span style="color:#b9b0e0;">v1.0</span></span>
        </div>

    </div>
</body>
</html>
    '''

@app.route('/health')
def health():
    return jsonify({"status": "healthy", "message": "API is running"})

# For Vercel - WSGI compatible
def application(environ, start_response):
    return app(environ, start_response)

# For local development
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000, debug=False)