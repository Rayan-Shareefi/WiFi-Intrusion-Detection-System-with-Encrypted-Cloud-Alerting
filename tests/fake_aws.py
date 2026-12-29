"""
fake_aws.py — a small stand-in for the AWS services, so the cloud code runs on a PC.

It is strict where the real services are: numbers come back as Decimal, floats are
refused, empty expressions are errors, and an email subject must be short plain ASCII.

The code under test is taken from the zips that tools/build_lambda_zips.py makes, so it
is exactly what gets uploaded.
"""

import copy
import importlib.util
import os
import re
import sys
import tempfile
import types
import zipfile
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "cloud" / "shared"), str(ROOT / "tools")]
import build_lambda_zips  # noqa: E402

_unpacked = tempfile.TemporaryDirectory(prefix="wids_", ignore_cleanup_errors=True)
for _zip in build_lambda_zips.build(Path(_unpacked.name)):
    with zipfile.ZipFile(_zip) as _z:
        _z.extractall(Path(_unpacked.name) / _zip.stem)


class AwsError(Exception):
    pass


def _stored(v):
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, float):
        raise TypeError("Float types are not supported. Use Decimal types instead.")
    if isinstance(v, (int, Decimal)):
        if abs(int(v)) >= 10 ** 38:
            raise AwsError("ValidationException: Number overflow")
        return Decimal(v)
    if isinstance(v, (list, tuple)):
        return [_stored(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _stored(x) for k, x in v.items()}
    raise TypeError(f"Unsupported type {type(v)}")


class FakeTable:
    def __init__(self):
        self.items, self.denied, self.calls, self.page = {}, set(), [], 1000

    def _start(self, action, key):
        self.calls.append((action, key[0]))
        if action in self.denied:
            raise AwsError(f"An error occurred (AccessDeniedException) when calling the {action} operation")
        if not isinstance(key[0], str) or not key[0] or isinstance(key[1], (str, bool)) or key[1] is None:
            raise AwsError("ValidationException: The provided key element does not match the schema")

    def get_item(self, Key):
        k = (Key["device"], Key["ts"])
        self._start("GetItem", k)
        item = self.items.get((k[0], int(k[1])))
        return {"Item": copy.deepcopy(item)} if item else {}

    def put_item(self, Item, ConditionExpression=None):
        k = (Item["device"], Item["ts"])
        self._start("PutItem", k)
        k = (k[0], int(k[1]))
        if ConditionExpression is not None:
            if ConditionExpression != "attribute_not_exists(ts)":
                raise AwsError("ValidationException: the stand-in does not know this condition")
            if k in self.items:
                raise AwsError("An error occurred (ConditionalCheckFailedException)")
        self.items[k] = _stored(Item)

    def query(self, KeyConditionExpression, ScanIndexForward=True, Limit=None, ExclusiveStartKey=None, ConsistentRead=False):
        name = KeyConditionExpression.value
        self._start("Query", (name, 0))
        keys = sorted((k for k in self.items if k[0] == name), key=lambda k: k[1], reverse=not ScanIndexForward)
        if ExclusiveStartKey:
            at = keys.index((ExclusiveStartKey["device"], int(ExclusiveStartKey["ts"]))) + 1
            keys = keys[at:]
        size = min(self.page, Limit or self.page)
        out = {"Items": [copy.deepcopy(self.items[k]) for k in keys[:size]]}
        if len(keys) > size:
            out["LastEvaluatedKey"] = {"device": name, "ts": Decimal(keys[size - 1][1])}
        return out

    def update_item(self, Key, UpdateExpression, ExpressionAttributeNames, ExpressionAttributeValues=None):
        k = (Key["device"], Key["ts"])
        self._start("UpdateItem", k)
        k = (k[0], int(k[1]))
        if ExpressionAttributeValues is not None and not ExpressionAttributeValues:
            raise AwsError("ValidationException: ExpressionAttributeValues must not be empty")
        m = re.fullmatch(r"(?:SET (?P<set>[^R]*?))?\s*(?:REMOVE (?P<rem>.*))?", UpdateExpression)
        if not UpdateExpression or not m:
            raise AwsError("ValidationException: Invalid UpdateExpression: " + UpdateExpression)
        item = self.items.setdefault(k, {"device": k[0], "ts": Decimal(k[1])})
        used = set()
        for part in filter(None, (m["set"] or "").split(",")):
            name, value = (x.strip() for x in part.split("="))
            used |= {name, value}
            item[ExpressionAttributeNames[name]] = _stored(ExpressionAttributeValues[value])
        for name in filter(None, (x.strip() for x in (m["rem"] or "").split(","))):
            used.add(name)
            item.pop(ExpressionAttributeNames[name], None)
        if used != set(ExpressionAttributeNames) | set(ExpressionAttributeValues or {}):
            raise AwsError("ValidationException: unused names or values")

    def delete_item(self, Key):
        k = (Key["device"], Key["ts"])
        self._start("DeleteItem", k)
        self.items.pop((k[0], int(k[1])), None)

    # -- for the tests --
    def of(self, name):
        return [self.items[k] for k in sorted(self.items) if k[0] == name]

    def one(self, name, number=0):
        return self.items.get((name, number), {})


class FakeSns:
    def __init__(self):
        self.mails, self.broken = [], False

    def publish(self, TopicArn, Subject, Message):
        if self.broken:
            raise AwsError("AuthorizationError when calling the Publish operation")
        assert TopicArn, "no topic"
        assert Subject.isascii() and 0 < len(Subject) < 100 and "\n" not in Subject, f"bad subject: {Subject!r}"
        assert Message.strip(), "empty email"
        self.mails.append((Subject, Message))


class FakeCloudWatch:
    def __init__(self):
        self.count = 0

    def put_metric_data(self, Namespace, MetricData):
        assert Namespace == "WIDS" and MetricData[0]["MetricName"] == "HeartbeatReceived"
        self.count += 1


class _Key:
    def __init__(self, name):
        self.name = name

    def eq(self, value):
        self.value = value
        return self


class Aws:
    """One account: a table, an email topic and the metric."""

    def __init__(self):
        self.table, self.sns, self.cw = FakeTable(), FakeSns(), FakeCloudWatch()

    def load(self, package, **env):
        """Import a function ("wids-alert-handler" or "wids-dashboard") connected to this account."""
        for name in ("SNS_TOPIC_ARN", "TABLE_NAME", "INGEST_TOKEN", "DASH_TOKEN", "DASHBOARD_URL", "UTC_OFFSET_HOURS", "MAKER_LOOKUP", "DEVICE_NAME"):
            os.environ.pop(name, None)
        os.environ.update({"SNS_TOPIC_ARN": "topic", "TABLE_NAME": "WidsAlerts", "INGEST_TOKEN": "ingest-secret", "DASH_TOKEN": "dash-secret", **env})
        boto3 = types.ModuleType("boto3")
        boto3.client = lambda name: {"sns": self.sns, "cloudwatch": self.cw}[name]
        boto3.resource = lambda name: types.SimpleNamespace(Table=lambda table_name: self.table)
        dynamodb, conditions = types.ModuleType("boto3.dynamodb"), types.ModuleType("boto3.dynamodb.conditions")
        conditions.Key = _Key
        sys.modules.update({"boto3": boto3, "boto3.dynamodb": dynamodb, "boto3.dynamodb.conditions": conditions})
        path = Path(_unpacked.name) / package / "lambda_function.py"
        spec = importlib.util.spec_from_file_location(package.replace("-", "_"), path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
