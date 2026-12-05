def is_false_positive(score:float,threshold:float)-> bool:
    
    """Un score sous le seuil est considéré comme un faux positif."""
    return score<threshold