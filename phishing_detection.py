import os
import json
import time
import hashlib
import joblib
import pandas as pd
from flask import Flask, request, jsonify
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
        if url not in self.votes:
            self.votes[url] = {"phish": 0, "legit": 0}
        if is_phish:
            self.votes[url]["phish"] += 1
        else:
            self.votes[url]["legit"] += 1

    def get_status(self, url):
        if url not in self.votes:
            return {"phish": 0, "legit": 0, "label": "Unknown"}

        data = self.votes[url]
        total_votes = data["phish"] + data["legit"]

        if total_votes >= 5:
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
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")

model = joblib.load(MODEL_PATH)

# Initialize blockchain and voting
blockchain = Blockchain()
vote_system = VoteSystem()

def predict_url(url):
    features_list = featureExtraction(url)
    df = pd.DataFrame([features_list], columns=FEATURE_COLUMNS)

    # Get prediction probability
    proba = float(model.predict_proba(df)[0][1])  # probability of phishing

    # Some datasets may include this feature
    is_legit_brand = "is_legit_brand" in FEATURE_COLUMNS and bool(df.iloc[0][FEATURE_COLUMNS.index("is_legit_brand")])

    # Determine label
    if is_legit_brand:
        label = "Legitimate" if proba < 0.98 else "Phishing"
    else:
        label = "Phishing" if proba >= 0.5 else "Legitimate"

    # Check community consensus
    vote_status = vote_system.get_status(url)
    if vote_status["label"] in ["Phishing", "Legitimate"]:
        label = f"{vote_status['label']} (Community Verified)"

    # Prepare blockchain record
    data = {
        "url": url,
        "prediction": label,
        "probability": round(proba, 4),
        "votes": vote_status
    }

    blockchain.add_block(data)
    return data



app = Flask(__name__)

@app.route("/", methods=["GET"])
def home():
    return jsonify({"message": " Phishing Detection + Blockchain API is running!"}), 200


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' in request"}), 400

    try:
        url = data["url"]
        result = predict_url(url)

        
        return jsonify({
            "url": result["url"],
            "prediction": result["prediction"],
            "probability": result["probability"],
            "votes": result["votes"],
            "is_chain_valid": blockchain.is_chain_valid(),
            "chain_length": len(blockchain.chain),
            "message": "Phishing Detected " if "Phishing" in result["prediction"] else "Safe "
        }), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/chain", methods=["GET"])
def get_chain():
    return jsonify({
        "chain_length": len(blockchain.chain),
        "is_chain_valid": blockchain.is_chain_valid(),
        "chain": blockchain.to_dict()
    }), 200


@app.route("/vote", methods=["POST"])
def vote():
    data = request.get_json()
    if not data or "url" not in data or "is_phish" not in data:
        return jsonify({"error": "Missing 'url' or 'is_phish' in request"}), 400

    url = data["url"]
    is_phish = bool(data["is_phish"])
    vote_system.cast_vote(url, is_phish)

    return jsonify({
        "message": " Vote recorded successfully!",
        "current_status": vote_system.get_status(url)
    }), 200



if __name__ == "__main__":
    print(" Starting Phishing Detection + Blockchain Server...")
    app.run(host="0.0.0.0", port=5000, debug=True)



