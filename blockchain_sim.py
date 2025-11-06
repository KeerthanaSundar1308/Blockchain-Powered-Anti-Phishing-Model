import joblib
import pandas as pd
import hashlib
import json
import time
from feature_extraction import featureExtraction, FEATURE_COLUMNS

class Block:
    def __init__(self, index, timestamp, data, previous_hash):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        block_string = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash
        }, sort_keys=True).encode()
        return hashlib.sha256(block_string).hexdigest()


class Blockchain:
    def __init__(self):
        self.chain = [self.create_genesis_block()]

    def create_genesis_block(self):
        return Block(0, time.time(), {"message": "Genesis Block"}, "0")

    def get_latest_block(self):
        return self.chain[-1]

    def add_block(self, data):
        last_block = self.get_latest_block()
        new_block = Block(len(self.chain), time.time(), data, last_block.hash)
        self.chain.append(new_block)

    def is_chain_valid(self):
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]
            if current.hash != current.calculate_hash():
                return False
            if current.previous_hash != previous.hash:
                return False
        return True

    def to_dict(self):
        return [{
            "index": block.index,
            "timestamp": time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(block.timestamp)),
            "data": block.data,
            "hash": block.hash,
            "previous_hash": block.previous_hash
        } for block in self.chain]


class VoteSystem:
    def __init__(self):
        self.votes = {}  # {url: {"phish": count, "legit": count}}

    def cast_vote(self, url, is_phish):
        """Users can vote whether a site is phishing or legitimate."""
        if url not in self.votes:
            self.votes[url] = {"phish": 0, "legit": 0}
        if is_phish:
            self.votes[url]["phish"] += 1
        else:
            self.votes[url]["legit"] += 1

    def get_status(self, url):
        """Check voting results and derive consensus."""
        if url not in self.votes:
            return {"phish": 0, "legit": 0, "label": "Unknown"}

        data = self.votes[url]
        total_votes = data["phish"] + data["legit"]

        if total_votes >= 5:  # at least 5 votes for consensus
            if data["phish"] > data["legit"]:
                label = "Phishing"
            elif data["legit"] > data["phish"]:
                label = "Legitimate"
            else:
                label = "Tied"
        else:
            label = "Pending"

        return {"phish": data["phish"], "legit": data["legit"], "label": label}


MODEL_PATH = "../model/rf_phish_model.joblib"
model = joblib.load(MODEL_PATH)

blockchain = Blockchain()
vote_system = VoteSystem()


def predict_url(url):
    features_list = featureExtraction(url)
    df = pd.DataFrame([features_list], columns=FEATURE_COLUMNS)

    proba = float(model.predict_proba(df)[0][1])
    is_legit = bool(df.iloc[0][FEATURE_COLUMNS.index("is_legit_brand")])

    if is_legit:
        label = "Legitimate" if proba < 0.98 else "Phishing"
    else:
        label = "Phishing" if proba >= 0.5 else "Legitimate"

    vote_status = vote_system.get_status(url)
    if vote_status["label"] in ["Phishing", "Legitimate"]:
        label = f"{vote_status['label']} (Community Verified)"

    data = {
        "url": url,
        "prediction": label,
        "probability": round(proba, 4),
        "votes": vote_status
    }
    blockchain.add_block(data)

    return data


if __name__ == "__main__":
    # simulate community voting
    url1 = "https://www.flipkart.com/"
    for _ in range(5):
        vote_system.cast_vote(url1, False)  # 5 people vote legitimate

    url2 = "https://secure-login-example.com/verify-account"
    for _ in range(6):
        vote_system.cast_vote(url2, True)  # 6 people vote phishing

    test_urls = [
        "https://www.paypal.com/in/home",
        url1,
        url2
    ]

    for u in test_urls:
        print(predict_url(u))

    print("\n✅ Blockchain Data:")
    for block in blockchain.to_dict():
        print(json.dumps(block, indent=2))
