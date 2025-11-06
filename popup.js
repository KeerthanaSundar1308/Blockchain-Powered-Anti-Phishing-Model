document.getElementById("checkBtn").addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const currentUrl = tabs[0].url;

    chrome.runtime.sendMessage(
      { action: "checkURL", url: currentUrl },
      (response) => {
        const resultDiv = document.getElementById("result");
        if (response.error) {
          resultDiv.innerHTML = "❌ Error: " + response.error;
        } else {
          const color = response.prediction === "Phishing" ? "red" : "green";
          resultDiv.innerHTML = `
            <p>URL: ${currentUrl}</p>
            <p style="color:${color}">
              <b>${response.prediction}</b> (prob: ${response.probability})
            </p>
          `;
        }
      }
    );
  });
});
