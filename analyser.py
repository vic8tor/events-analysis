import json
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

# 1. Загрузка
with open("botsv1.json", encoding="utf-8") as f:
    df = pd.DataFrame([x["result"] for x in json.load(f)])

with open("bostv1.json", encoding="utf-8") as f:
    data = json.load(f)
    df = pd.DataFrame(x["result"] for x in data)
    
# 2. Windows — топ-10 EventCode
win = df[df["sourcetype"] == "WinEventLog:Security"]
top_win = win["EventCode"].value_counts().head(10)


# 3. DNS — топ-10 запросов
dns = df[df["QueryName"].notna()].copy()
dns["QueryName"] = dns["QueryName"].astype(str).str.lower()
top_dns = dns["QueryName"].value_counts().head(10)

# 4. Графики
fig, axes = plt.subplots(1, 2, figsize=(15, 6))

sns.barplot(x=top_win.values, y=top_win.index, ax=axes[0])
axes[0].set_title("Топ-10 WinEventLog (EventCode)")
axes[0].set_xlabel("Количество")

sns.barplot(x=top_dns.values, y=top_dns.index, ax=axes[1])
axes[1].set_title("Топ-10 DNS-запросов")
axes[1].set_xlabel("Количество")

plt.tight_layout()
plt.savefig("top10_suspicious.png", dpi=150)
plt.show()
