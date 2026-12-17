# Lab 3 – Deep Learning for NLP with PyTorch

**Asmaa Atouailaa**

The goal of this lab is to get familiar with PyTorch and build sequence models for NLP: RNN, Bidirectional RNN, GRU and LSTM on Arabic text, then a Transformer (GPT-2) for text generation.

All the code is in [`Atelier3_DeepLearning.ipynb`](Atelier3_DeepLearning.ipynb). It was run on Google Colab with a T4 GPU.

---

## Part 1 – Classification task (Arabic texts)

### 1. Data collection
- **Topic:** الذكاء الاصطناعي (artificial intelligence)
- **Scraping:** `requests` + `BeautifulSoup`. Arabic Wikipedia articles were found through its search API, both on-topic (AI, machine learning, deep learning, NLP, robots…) and off-topic (football, cooking, tourism…), so the scores cover the whole 0–10 range. Extra Arabic sites can be added in `EXTRA_URLS`.
- **Score (0–10):** labelling every paragraph by hand wasn't realistic, so the relevance is computed automatically from the TF-IDF similarity with a description of the topic (60%) and the density of topic keywords (40%). My first version used min-max scaling, but most scores ended up between 0 and 5, because a few very relevant paragraphs squashed all the others. So I converted the relevance into a **percentile rank** (0 = least relevant, 10 = most relevant), rounded to 0.5. The order of the texts doesn't change, but the scores use the whole scale.
- **Dataset:** `arabic_ai_relevance_dataset.csv`, with **2,084 paragraphs** (columns `Text`, `Score`).

| Text | Score |
|---|---|
| تأسس الذكاء الاصطناعي تخصصًا أكاديميًا سنة 1956… | 10.0 |
| ألهمت هذه الأبحاث خوارزميات، مثل متغير من نيوك… | 8.5 |
| في خارج الولايات المتحدة وكندا تسمى الرياضة كرة… | 3.5 |

After discretisation: 781 low, 625 medium, 678 high.

### 2. Preprocessing pipeline
1. **Normalisation:** remove diacritics and tatweel, unify أ/إ/آ → ا, ى → ي, ة → ه, keep Arabic letters only
2. **Tokenisation:** split into words
3. **Stop words:** NLTK Arabic stop-word list
4. **Stemming:** ISRI stemmer (NLTK)
5. **Lemmatisation:** Qalsadi (shown as an alternative to stemming)
6. **Discretisation:** score → 3 classes: low (< 4), medium (4–6.5), high (≥ 7)
7. Vocabulary built from the training set, sequences padded or cut to 100 tokens

Split: 68% train / 12% validation / 20% test.

### 3. Models and hyper-parameter tuning
The four models share the same structure: Embedding (128) → recurrent layer → Dropout → Linear → sigmoid × 10, which predicts the score. They're trained with MSE loss, Adam, gradient clipping and early stopping.

Grid search on the validation set: hidden size {64, 128}, learning rate {1e-3, 3e-3}, dropout {0.2, 0.4}.

| Model | Best hidden | Best lr | Best dropout |
|---|---|---|---|
| RNN | 64 | 0.001 | 0.2 |
| BiRNN | 64 | 0.001 | 0.4 |
| GRU | 128 | 0.003 | 0.4 |
| LSTM | 128 | 0.001 | 0.4 |

Best validation MSE: GRU 2.43, LSTM 3.00, RNN 4.32, BiRNN 4.66. GRU and LSTM do better with more capacity (hidden = 128). RNN and BiRNN prefer hidden = 64 and lr = 0.001: a bigger or faster RNN overfits or becomes unstable.

### 4. Evaluation (test set)
| Model | MSE | RMSE | MAE | R² | Accuracy (3 classes) | Macro-F1 |
|---|---|---|---|---|---|---|
| RNN | 5.813 | 2.411 | 1.849 | 0.299 | 0.540 | 0.530 |
| BiRNN | 5.104 | 2.259 | 1.738 | 0.384 | 0.568 | 0.562 |
| **GRU** | **2.675** | **1.635** | **1.255** | **0.677** | **0.705** | **0.701** |
| LSTM | 3.445 | 1.856 | 1.451 | 0.584 | 0.681 | 0.654 |

Confusion matrix of the best model (GRU), rows = true, columns = predicted (low / medium / high):

| | low | medium | high |
|---|---|---|---|
| **low** | 119 | 37 | 0 |
| **medium** | 41 | 68 | 16 |
| **high** | 3 | 26 | 107 |

On new sentences, the GRU gives **8.8** to a sentence about deep learning and **1.6** to a sentence about football.

**Comments:**
- **GRU is the best model**: it misses the score by about ±1.6 points and finds the right class 70% of the time (33% would be random).
- GRU and LSTM are clearly better than RNN and BiRNN. Their gates keep the information over the whole paragraph (55 tokens on average), while the simple RNN suffers from the vanishing gradient. The loss curves also show that RNN and BiRNN start overfitting after about 3 epochs.
- BiRNN is better than RNN because it reads the text in both directions.
- GRU beats LSTM with fewer parameters (608k vs 641k). With a small dataset, the simpler model generalises better.
- The model almost never confuses "low" and "high". The "medium" class is the hardest, since those texts are in between.

**About BLEU:** BLEU measures how close a *generated* text is to a reference text. The Part 1 models output a number, not a sentence, so BLEU doesn't make sense for them. I used it in Part 2 instead, to evaluate GPT-2's generations.

---

## Part 2 – Transformer (text generation with GPT-2)
- **Library:** Hugging Face `transformers`, the current name of `pytorch-transformers`
- **Custom dataset:** paragraphs scraped from English Wikipedia articles about **cybersecurity** (malware, phishing, ransomware, SOC, IDS…), saved in `cyber_dataset.txt`
- **Fine-tuning:** GPT-2 (124M), blocks of 128 tokens, 3 epochs, AdamW (lr = 5e-5), linear warm-up scheduler

| | Perplexity (held-out) |
|---|---|
| GPT-2 before fine-tuning | 37.72 |
| GPT-2 after fine-tuning | **34.14** |

Training loss: 3.785 → 3.401 → 3.217 (612 paragraphs, 477 blocks of 128 tokens).

BLEU on held-out continuations (fine-tuned model): **0.78**. That's very low, but expected for open generation: there are many good ways to continue a sentence and BLEU only rewards the exact words of the reference. BLEU suits translation better, and here perplexity is the more meaningful metric.

**Example:** prompt *"A security operations center detects ransomware when"*
- **Before:** "…when it is detected that contains malware code, such as the one in this article. We will show you some ways for users who wish to use" (generic, web-tutorial style)
- **After:** "…when it is detected and responds immediately. Typically, a vulnerability in an application…" (incident-response style)

Other generation: *"Phishing emails are dangerous because they can be easily disguised as legitimate ones. For example, some spoofed documents contain sensitive information such as a credit card number…"*

The vocabulary is right, but the model sometimes says things that are false (it calls IP addresses "FTP"). It learned which words go together, not what they mean, so it hallucinates.

---

## Synthesis
In this lab I learned how to build a full NLP project in PyTorch, from collecting the data to evaluating the models. Scraping showed me that real data is messy and that cleaning it takes time, especially for Arabic: diacritics, different forms of the same letter, and words with many prefixes and suffixes, which is why stemming matters.

Comparing the four architectures, I saw in practice why GRU and LSTM work better than a simple RNN: their gates keep information over long sequences. A bidirectional RNN also helps because it sees the context on both sides of each word. Hyper-parameter tuning and early stopping made a real difference and helped avoid overfitting on a small dataset.

With GPT-2, I saw the power of transfer learning: only 3 epochs on 612 cybersecurity paragraphs were enough to make the model write with the vocabulary of the domain, and its perplexity dropped from 37.7 to 34.1. I also saw its limits: the text sounds right but can be false, so a generated text always needs to be checked. I also learned that each metric has its use. MSE/MAE and F1 fit a scoring task, while BLEU and perplexity fit text generation.

---

## How to run
1. Open `Atelier3_DeepLearning.ipynb` in Google Colab
2. Runtime → Change runtime type → **T4 GPU**
3. Runtime → Run all
