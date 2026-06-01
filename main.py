from __future__ import annotations
import json
from pprint import pprint
import random
import time
import urllib.parse
import requests
import hmac
import base64
from hashlib import sha1
from typing import Tuple


from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
import binascii

import os




def get_len_char(string):
    length = len(string)
    return chr(length)

def encrypt(session_key, email, password, n_value, e_value):
    message = get_len_char(session_key) + session_key + get_len_char(email) + email + get_len_char(password) + password
    evalue = int(n_value, 16)
    n = int(e_value, 16)
    public_key = RSA.construct((n, evalue))
    cipher = PKCS1_v1_5.new(public_key)
    message_bytes = message.encode('utf-8')
    encrypted_message = cipher.encrypt(message_bytes)
    encrypted_message_hex = binascii.hexlify(encrypted_message).decode('utf-8')
    return encrypted_message_hex



class AuthError(Exception):
    pass

class TimeLimitError(Exception):
    pass

device_key_chars = "abcdefghijklmnopqrstuvwxyz0123456789"

api_key = b"gUtPzJFZch4ZyAGviiyH94P99lQ3pFdRTwpJWDlSGFfwgpr6ses5ALOxWHOIT7R1"
user_agent = "nApps (Android 14; SM-A236B; linewebtoon; 3.3.2)"
device_key = "".join(random.choice(device_key_chars) for _ in range(32))
push_token = ""
session = requests.Session()

class WebtoonApiCall:
    def __init__(self, api: WebtoonApi, name: str) -> None:
        self.api = api
        self.name = name

    def __call__(self, method: str = "GET", return_cookies: bool = False, **kwargs) -> dict:
        default_params = {
            "v": kwargs.get("v", 1),
            "serviceZone": "GLOBAL",
            "language": "en",
            "locale": "en",
            "platform": "APP_ANDROID"
        }
        kwargs.update(default_params)
        url = f"https://global.apis.naver.com/lineWebtoon/webtoon/{self.name}"
        request = requests.models.PreparedRequest()
        request.prepare(url=url, params=kwargs)

        if request.url is None:
            raise ValueError("Error in parameters")

        return self.api.send_request(request.url, method, kwargs, return_cookies)

class WebtoonApi:
    def __init__(self):
        self.device_key = "".join(random.choice(device_key_chars) for _ in range(32))
    def login(self, username: str, password: str) -> None:
        self.rsa_keys = self.getRsaKey() # api call
        n_value = self.rsa_keys['nvalue']
        e_value = self.rsa_keys['evalue']
        session_key = self.rsa_keys['sessionKey']
        key_name = self.rsa_keys["keyName"]

        # print(session_key, username, password, n_value, e_value)
        encrypted_password = encrypt(session_key, username, password, n_value, e_value)
        # print(encrypted_password)
        response = self.loginById(
            method="POST",
            serviceZone="GLOBAL",
            encpw=encrypted_password,
            loginType='EMAIL',
            v=3,
            language='en',
            encnm=key_name
        )
        self.neo_ses = response["ses"]

        response = self.setDeviceInfo(
            return_cookies=True,
            deviceKey=self.device_key,
            appType="LINEWEBTOON",
            pushToken=push_token,
            pushCode="FCMV1",
            serviceZone="GLOBAL",
            v=1,
            language="en",
            locale="en",
            platform="APP_ANDROID"
        )
        self.neo_chk = self.extract_cookie(response["headers"], "NEO_CHK")

    def __generate_signature(self, data: bytes) -> str:
        mac = hmac.new(api_key, data, sha1)
        return base64.b64encode(mac.digest()).decode('utf-8').strip()

    def get_current_time(self) -> str:
        url = "https://global.apis.naver.com/currentTime"
        response = session.get(url, headers={"User-Agent": user_agent})
        response.raise_for_status()  # Ensure we raise an exception for HTTP errors
        return response.content

    def get_signed_url(self, webtoon_url: str) -> Tuple[str, str, str]:
        url = webtoon_url.encode("utf-8")
        # response = session.get(
        #     "https://global.apis.naver.com/currentTime",
        #     headers={"User-Agent": user_agent},
        # )
        # response.raise_for_status()  # Ensure we raise an exception for HTTP errors
        current_time = self.get_current_time()
        signature = self.__generate_signature(url[:255] + current_time)
        return webtoon_url, current_time.decode(), signature

    def send_request(self, unsigned_url: str, method: str, data: dict = None, return_cookies: bool = False) -> dict:
        webtoon_url, msgpad, md = self.get_signed_url(unsigned_url)
        headers = {
            "User-Agent": user_agent,
            "Content-Length": "0",
            "wtu": self.device_key,
            "Accept-Encoding": "gzip",
            "Cookie": f'NEO_SES="{self.neo_ses}"; NEO_CHK="{self.neo_chk}"'
        }
        params = {
            "msgpad": msgpad,
            "md": md
        }

        if method == "GET":
            response = session.get(webtoon_url, params=params, headers=headers)
        elif method == "POST":
            url_with_params = f"{webtoon_url}&msgpad={params['msgpad']}&md={params['md']}"
            # print(url_with_params, data, headers, sep="\n\n")
            response = session.post(url_with_params, json=data, headers=headers)
        elif method == "PUT":
            response = session.put(webtoon_url, params=params, json=data, headers=headers)
        elif method == "DELETE":
            response = session.delete(webtoon_url, params=params, json=data, headers=headers)
        else:
            raise ValueError(f"Unsupported HTTP method: {method}")

        response_data = json.loads(response.text)

        if response_data.get("error_code") is not None:
            if response_data["error_code"] == "025":
                raise TimeLimitError(response_data["message"])
            elif response_data["error_code"] == "024":
                raise AuthError(response_data["message"])

        if return_cookies:
            return {
                "result": response_data["message"]["result"],
                "cookies": response.cookies.get_dict(),
                "headers": response.headers
            }

        # print(response_data)
        if "message" not in response_data:
            # print(url_with_params)
            print(response_data)
        if "result" not in response_data["message"]:
            # print(response_data["message"]["message"])
            return None
        return response_data["message"]["result"]

    def extract_cookie(self, headers: dict, cookie_name: str) -> str:
        cookies = headers.get('set-cookie', '').split('; ')
        for cookie in cookies:
            if cookie_name in cookie:
                return cookie[cookie.find("=")+2:-1]
        return ""

    def get_static_content(self, path: str) -> bytes:
        url = urllib.parse.urljoin("https://webtoon-phinf.pstatic.net", path)
        return session.get(
            url,
            headers={"Referer": "http://m.webtoons.com/", "User-Agent": user_agent},
        ).content

    def __getattr__(self, name: str) -> WebtoonApiCall:
        return WebtoonApiCall(self, name)

# Example usage below

# Some api paths you can try
# hasAgreedPolicy    Check if user has agreed
# coinAbuserCheck    Check if user is blacklisted from using coins
# buyProduct    In charge of coin purchases, as well as ads and daily passes. Takes productId ("linewebtoon-WEBTOON-titleNo-episodeNo"), productSaleUnitId(productId-reward_ad-1 or complete_daily_pass-1), price
# getImageSecureToken     Gets some kind of token, not entirely sure why
# episodeInfoWithLogin    Fetches episode data. Needs to be purchased (see above) first if applicable.
# acceptInvitation    Use verification code.
   
def download_episode(episode, ads_used, dailypass_used):
    if os.path.isdir(episode["episodeTitle"]):
        print("Skipping", episode["episodeTitle"], "as it already exists")
        return
    episode_number = episode["episodeNo"]
    episode_title = episode["episodeTitle"]
    # if episode_number != 20:
    #     continue
    failed=False
    if "productInfo" in episode:
       
        # Needs to be purchased
        if ads_used < 100: # this can be fetched from the api, hardcoded here
            api.buyProduct(
                method="POST",
                price=0,
                productId=f"linewebtoon-WEBTOON-{series_no}-{episode_number}",
                productSaleUnitId=f"linewebtoon-WEBTOON-{series_no}-{episode_number}-reward_ad-1",
            )
            ads_used += 1
            print(f"Claimed ad for episode {episode_title}")
        elif dailypass_used < 1:
            api.buyProduct(
                method="POST",
                price=0,
                productId=f"linewebtoon-WEBTOON-{series_no}-{episode_number}",
                productSaleUnitId=f"linewebtoon-WEBTOON-{series_no}-{episode_number}-complete_daily_pass-1",
            )
            dailypass_used += 1
            print(f"Claimed daily pass for episode {episode_title}")
        elif BUY_EPISODES: # WARNING: it is cheaper to buy in bulk. Don't use this code.
            api.buyProduct(
                method="POST",
                price=3,
                productId=f"linewebtoon-WEBTOON-{series_no}-{episode_number}",
                productSaleUnitId=f"linewebtoon-WEBTOON-{series_no}-{episode_number}-complete-1",
        )
            print(f"Bought episode {episode_title}")
        else:
            print(f"Skipping episode {episode_title}, it needs to be bought")
            failed=True

    if not failed:
        response = api.episodeInfoWithLogin(
            v=4,
            titleNo=series_no,
            episodeNo=episode_number,
        )
        if response is None:
            print(f"Error in fetching episode {episode_number}")
            return

        title = response["episodeInfo"]["episodeTitle"]
        os.makedirs(title) # create the episode folder
        print("Saving episode", title)
        for image in response["episodeInfo"]["imageInfo"]:
            if "capture_warning" in image["url"]:
                continue # don't bother saving the anti-piracy image
            with open(f"{title}/image-{image['sortOrder']}.jpg", "wb") as file:
                file.write(api.get_static_content(image["url"]))
if __name__ == "__main__":
    # if you use a different method of login, you will have to extract the login token (NEO_SES) from the session and set it directly
    username = ""
    password = ""
    series_no = 1

    BUY_EPISODES = False # don't change to True

    api = WebtoonApi()
    api.login(username, password)

    account_data = api.getMemberInfo()
    if account_data is None:
        print("Error logging in.")
        exit() 
    print("Logged in as", account_data["nickname"])
    title_info = api.titleInfo(titleNo=series_no)
    total_episodes = title_info["titleInfo"]["totalEpisodeCount"]
    print(total_episodes, "episodes found.")

    payment_info = api.paymentInfo(titleNo=series_no)
    print(f"{payment_info["rewardAdInfo"]["remainedCount"]}/{payment_info["rewardAdInfo"]["dailyCapCount"]} ad passes left, {payment_info["dailyPassInfo"]["remainedCount"]}/{payment_info["dailyPassInfo"]["feedCount"]} daily pass")
    title_data = api.episodeList(v=6, titleNo=series_no, startIndex=0, pageSize=total_episodes)
    episodes = sorted(title_data["episodeList"]["episode"], key=lambda e: e["episodeNo"])

    print("Fetched episode list")

    ads_used = 0
    dailypass_used = 0

    for episode in episodes:
        errors=0
        while errors <= 5:
            try:
                download_episode(episode, ads_used, dailypass_used)
                break
            except Exception as e:
                print(e)
                errors+=1
                print("Retrying in 5 seconds")
                time.sleep(5)
