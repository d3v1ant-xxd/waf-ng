import time
from pathlib import Path

import numpy as np
import onnxruntime as ort
from transformers import RobertaTokenizer


MODEL_DIR = Path(__file__).parent / "models" / "codebert"
MODEL_PATH = MODEL_DIR / "model_quantized.onnx"
MAX_LENGTH = 256


class CodeBERTDetector:
    def __init__(self):
        if not MODEL_PATH.is_file():
            raise FileNotFoundError(f"Model not found: {MODEL_PATH}")

        # Load tokenizer entirely from local files.
        self.tokenizer = RobertaTokenizer(
            vocab_file=str(MODEL_DIR / "vocab.json"),
            merges_file=str(MODEL_DIR / "merges.txt"),
            model_max_length=MAX_LENGTH,
        )

        # CPU-only ONNX inference.
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1

        self.session = ort.InferenceSession(
            str(MODEL_PATH),
            sess_options=options,
            providers=["CPUExecutionProvider"],
        )

        input_names = {item.name for item in self.session.get_inputs()}
        required_inputs = {"input_ids", "attention_mask"}

        if not required_inputs.issubset(input_names):
            raise RuntimeError(
                f"Unexpected ONNX inputs: {input_names}"
            )

        output_names = {item.name for item in self.session.get_outputs()}

        if "probabilities" not in output_names:
            raise RuntimeError(
                f"Expected 'probabilities' output, got: {output_names}"
            )

        self.output_name = "probabilities"

    def predict(self, payload: str):
        started = time.perf_counter()

        encoded = self.tokenizer(
            payload,
            max_length=MAX_LENGTH,
            padding="max_length",
            truncation=True,
            return_tensors="np",
        )

        inputs = {
            "input_ids": encoded["input_ids"].astype(np.int64),
            "attention_mask": encoded["attention_mask"].astype(np.int64),
        }

        outputs = self.session.run(
            [self.output_name],
            inputs,
        )

        probabilities = np.asarray(outputs[0]).reshape(-1)

        if probabilities.size != 2:
            raise RuntimeError(
                f"Expected 2 class probabilities, got {probabilities.size}"
            )

        if not np.all(np.isfinite(probabilities)):
            raise RuntimeError("Model returned non-finite probabilities")

        # Class 0 = benign; class 1 = malicious.
        benign_probability = float(probabilities[0])
        malicious_probability = float(probabilities[1])

        prediction = (
            "malicious"
            if malicious_probability > benign_probability
            else "benign"
        )

        latency_ms = (time.perf_counter() - started) * 1000

        return {
            "prediction": prediction,
            "confidence": max(benign_probability, malicious_probability),
            "probabilities": {
                "benign": benign_probability,
                "malicious": malicious_probability,
            },
            "inference_ms": round(latency_ms, 3),
            "model": "codebert-onnx-quantized",
        }
