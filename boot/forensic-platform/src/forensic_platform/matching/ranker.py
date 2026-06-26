from typing import List, Dict, Any

class ArtifactRanker:
    @staticmethod
    def hamming(a: str, b: str) -> int:
        if not a or not b or len(a) != len(b): return 999
        return sum(c1 != c2 for c1, c2 in zip(a, b))

    @classmethod
    def rank(cls, carved: List[Dict[str, Any]], recovered: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        results = []
        for c in carved:
            best_score = 0
            best_ref = None
            for r in recovered:
                score = 0
                if c.get("size") == r.get("size"): score += 20
                if c.get("width") and c.get("width") == r.get("width"): score += 30
                if cls.hamming(c.get("ahash", ""), r.get("ahash", "")) <= 4: score += 50
                
                if score > best_score:
                    best_score = score
                    best_ref = r
            
            if best_ref and best_score > 0:
                results.append({
                    "carved_file": c["name"],
                    "matched_file": best_ref["name"],
                    "score": best_score
                })
        return sorted(results, key=lambda x: x["score"], reverse=True)
