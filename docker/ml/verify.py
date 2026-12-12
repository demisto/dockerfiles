import torch.nn as nn
import os
import fasttext
import sklearn
import numpy
import pandas
import nltk
import lime
import tabulate
from Crypto.Hash import SHA256
import spacy
nlp = spacy.load('en_core_web_sm', disable=['tagger', 'parser', 'ner', 'textcat'])
doc = nlp('tokenize this sentence')
import demisto_ml
import catboost
import langdetect
import onnx

def verify_stat(filename):
    res = os.stat(filename)
    assert res.st_uid == 4000
    assert res.st_gid == 4000
    assert oct(res.st_mode)[-3:] == '775'


def verify_not_writable_by_others(top):
    # nltk>=3.10.4 refuses data that is not owned by root or the running user,
    # or that is group/world-writable.
    for root, dirs, files in os.walk(top):
        for name in [root] + [os.path.join(root, f) for f in files]:
            res = os.lstat(name)
            assert res.st_uid == 0, '%s is not owned by root' % name
            assert not res.st_mode & 0o022, '%s is writable by group or others' % name


verify_stat('/ml/encrypted_model.b')
verify_not_writable_by_others('/ml/nltk_data')
verify_stat('/ml/oob_evaluation.txt')

# Load the nltk data for real: importing nltk does not touch /ml/nltk_data.
from nltk import word_tokenize
from nltk.corpus import stopwords
assert word_tokenize('Hello there.') == ['Hello', 'there', '.']
assert 'the' in stopwords.words('english')


print('All package imported succesfully')







