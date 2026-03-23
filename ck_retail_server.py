"""
CityKart Intelligence Platform v7.1
4 Snowflake tables: SALES_DASHBOARD, TARGET_DASHBOARD, STOCK_DASHBOARD, SSG_DASHBOARD

SSG_DASHBOARD columns (new schema):
  STORE_NAME, DEPARTMENT, CMP, BILLDATE, BILLMONTH, WEEK,
  CY_QTY, CY_SALES, CY_TAX, CY_COST, CY_MARGIN, CY_MARGIN_PCT,
  LY_QTY, LY_SALES, LY_TAX, LY_COST, LY_MARGIN, LY_MARGIN_PCT,
  SSG_SALES, SSG_QTY

SALES_DASHBOARD: STORE_NAME, DEPARTMENT, BILLDATE, BILLMONTH, WEEK, BILLQTY, NETAMT, TAXAMT, COSTAMT
TARGET_DASHBOARD: STORE_NAME, DEPARTMENT, BILLDATE, BILLMONTH, WEEK, TGT_QTY, TGT_VAL
STOCK_DASHBOARD: STORE_NAME, DEPARTMENT, BILLDATE, BILLMONTH, WEEK, TOTAL_STK_Q, TOTAL_STK_V

GM = (NETAMT-TAXAMT-COSTAMT)/(NETAMT-TAXAMT)*100
ST = BILLQTY/(BILLQTY+TOTAL_STK_Q)*100
"""
from fastapi import FastAPI, HTTPException, Depends, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import pandas as pd, numpy as np
import os, threading, time, pickle, gzip, gc, io, csv, logging, hashlib, hmac, base64, json
import math

class SafeJSONEncoder(json.JSONEncoder):
    """Converts NaN/Inf to 0 so FastAPI never crashes on float edge cases."""
    def default(self, obj):
        if isinstance(obj, np.integer): return int(obj)
        if isinstance(obj, np.floating):
            f = float(obj)
            return 0 if (math.isnan(f) or math.isinf(f)) else f
        if isinstance(obj, np.bool_): return bool(obj)
        if isinstance(obj, pd.Timestamp):
            try: return str(obj.date()) if not pd.isnull(obj) else None
            except: return None
        return super().default(obj)

    def encode(self, obj):
        return super().encode(self._sanitize(obj))

    def _sanitize(self, obj):
        if isinstance(obj, dict):
            return {k: self._sanitize(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self._sanitize(v) for v in obj]
        if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
            return 0
        if isinstance(obj, np.floating):
            f = float(obj)
            return 0 if (math.isnan(f) or math.isinf(f)) else f
        if isinstance(obj, np.integer): return int(obj)
        return obj
from typing import Optional
from pydantic import BaseModel
from datetime import date, datetime, timedelta, UTC,timezone

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
log = logging.getLogger(__name__)

SF_CONFIG = {
    "user":      "AMITMANGAL272727",
    "password":  "Amitmangal27061989",
    "account":   "NJJWBCP-LP60877",
    "warehouse": "COMPUTE_WH",
    "database":  "SNOWFLAKE_LEARNING_DB",
    "schema":    "PUBLIC",
    "role":      "ACCOUNTADMIN",
}
CLAUDE_KEY   = os.environ.get("ANTHROPIC_API_KEY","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")
CLAUDE_MODEL = "claude-sonnet-4-6"
CACHE_DIR    = "cache_ck"
PORT         = 8005
JWT_SECRET   = "CityKart_v71_RetailIntelligence_2024_Secure"

# ── 6 ROLES ───────────────────────────────────────────────
USERS = {
    "md":      {"password":"CK#MD@2024$Intel",  "role":"md",      "name":"Managing Director"},
    "ceo":     {"password":"CK#CEO@2024$Intel", "role":"ceo",     "name":"Chief Executive"},
    "hod":     {"password":"CK#HOD@2024$Intel", "role":"hod",     "name":"Head of Department"},
    "manager": {"password":"CK#Mgr@2024$Intel", "role":"manager", "name":"Store Manager"},
    "analyst": {"password":"CK#Ana@2024$Intel", "role":"analyst", "name":"Data Analyst"},
    "viewer":  {"password":"CK#View@2024$Intel","role":"viewer",  "name":"Board Viewer"},
}
ROLE_PERMS = {
    "md":      {"download":True, "cost":True, "stock":True, "target":True,"ssg":True,"refresh":True,"ai":True},
    "ceo":     {"download":False,"cost":True, "stock":True, "target":True,"ssg":True,"refresh":False,"ai":True},
    "hod":     {"download":True, "cost":False,"stock":True, "target":True,"ssg":True,"refresh":True,"ai":True},
    "manager": {"download":False,"cost":False,"stock":False,"target":True,"ssg":False,"refresh":False,"ai":True},
    "analyst": {"download":False,"cost":False,"stock":False,"target":False,"ssg":True,"refresh":False,"ai":True},
    "viewer":  {"download":False,"cost":False,"stock":False,"target":False,"ssg":False,"refresh":False,"ai":False},
}

def make_token(username):
    u = USERS[username]; p = ROLE_PERMS[u["role"]]
    payload = {"sub":username,"role":u["role"],"name":u["name"],"perms":p,
               "exp":(datetime.now(UTC)+timedelta(hours=12)).timestamp()}
    pb = base64.b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(JWT_SECRET.encode(), pb.encode(), hashlib.sha256).hexdigest()
    return f"{pb}.{sig}"

def verify_token(token):
    try:
        pb, sig = token.split(".")
        exp = hmac.new(JWT_SECRET.encode(), pb.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, exp): return None
        payload = json.loads(base64.b64decode(pb))
        if payload.get("exp",0) < datetime.now(UTC).timestamp(): return None
        return payload
    except: return None

security = HTTPBearer(auto_error=False)
def get_user(c:HTTPAuthorizationCredentials=Depends(security)):
    if not c: raise HTTPException(401,"Not authenticated")
    p = verify_token(c.credentials)
    if not p: raise HTTPException(401,"Invalid or expired token")
    return p
def get_user_opt(c:HTTPAuthorizationCredentials=Depends(security)):
    if not c: return None
    return verify_token(c.credentials)

# Default perms when no auth token — viewer level (read-only sales data)
_DEFAULT_USER={"sub":"guest","role":"viewer","name":"Guest","perms":{
    "download":False,"cost":False,"stock":False,"target":True,
    "ssg":True,"refresh":False,"ai":False}}

def get_user_or_guest(c:HTTPAuthorizationCredentials=Depends(security)):
    """Accept both authenticated and unauthenticated requests. Unauthenticated = guest viewer."""
    if not c: return _DEFAULT_USER
    p=verify_token(c.credentials)
    return p if p else _DEFAULT_USER

def qry(sql, lbl=""):
    t0 = time.time()
    try:
        import snowflake.connector
        conn = snowflake.connector.connect(**SF_CONFIG); cur = conn.cursor()
        try:
            cur.execute(sql)
            df = pd.DataFrame(cur.fetchall(), columns=[c[0].upper() for c in cur.description])
            log.info(f"  [{lbl}] {len(df):,} rows {time.time()-t0:.1f}s")
            return df
        finally: cur.close(); conn.close()
    except Exception as e: log.error(f"  [{lbl}] FAILED: {e}"); return pd.DataFrame()

# ── TABLE QUERIES ─────────────────────────────────────────
Q_SALES  = "SELECT STORE_NAME,DEPARTMENT,BILLDATE,BILLMONTH,WEEK,BILLQTY,NETAMT,TAXAMT,COSTAMT FROM SALES_DASHBOARD"
Q_TARGET = "SELECT STORE_NAME,DEPARTMENT,BILLDATE,BILLMONTH,WEEK,TGT_QTY,TGT_VAL FROM TARGET_DASHBOARD"
Q_STOCK  = "SELECT STORE_NAME,DEPARTMENT,BILLDATE,BILLMONTH,WEEK,TOTAL_STK_Q,TOTAL_STK_V FROM STOCK_DASHBOARD"
Q_SSG    = "SELECT STORE_NAME,DEPARTMENT,CMP,BILLDATE,BILLMONTH,WEEK,CY_QTY,CY_SALES,CY_TAX,CY_COST,CY_MARGIN,CY_MARGIN_PCT,LY_QTY,LY_SALES,LY_TAX,LY_COST,LY_MARGIN,LY_MARGIN_PCT,SSG_SALES,SSG_QTY FROM SSG_DASHBOARD"

_S={}; _lock=threading.Lock(); _running=False; _progress="idle"; _ts=0.0

def save_s():
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        with gzip.open(f"{CACHE_DIR}/ck_s.pkl.gz","wb") as f: pickle.dump(_S, f, protocol=4)
        log.info(f"Cache saved ({os.path.getsize(f'{CACHE_DIR}/ck_s.pkl.gz')//1024}KB)")
    except Exception as e: log.error(f"Save: {e}")

def load_s():
    p = f"{CACHE_DIR}/ck_s.pkl.gz"
    if not os.path.exists(p): return False
    try:
        with gzip.open(p,"rb") as f: d = pickle.load(f)
        with _lock: _S.update(d)
        log.info(f"Cache loaded (age={(time.time()-os.path.getmtime(p))/3600:.1f}h)")
        return True
    except Exception as e: log.error(f"Load: {e}"); return False

def sv(v):
    """Convert any value to JSON-safe type. Kills ALL NaN/Inf variants."""
    # None first
    if v is None: return None
    # numpy scalars
    if isinstance(v, np.integer): return int(v)
    if isinstance(v, np.floating):
        f = float(v)
        return 0 if (f != f or f == float('inf') or f == float('-inf')) else f
    if isinstance(v, np.bool_): return bool(v)
    # Python float
    if isinstance(v, float):
        return 0 if (v != v or v == float('inf') or v == float('-inf')) else v
    # Timestamps
    if isinstance(v, (pd.Timestamp, np.datetime64)):
        try:
            ts = pd.Timestamp(v)
            return None if pd.isna(ts) else str(ts.date())
        except: return None
    # pandas NA / NaT / NAType
    try:
        if pd.isna(v): return None
    except: pass
    # int
    if isinstance(v, (int, np.int_)): return int(v)
    return v

def sr(lst): return [{k: sv(v) for k,v in r.items()} for r in lst]

import math as _math

def dc(obj):
    """Recursively replace NaN/Inf with 0/None so JSON never crashes."""
    if isinstance(obj, dict):
        return {k: dc(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [dc(v) for v in obj]
    if isinstance(obj, float):
        return 0 if (_math.isnan(obj) or _math.isinf(obj)) else obj
    if isinstance(obj, np.floating):
        f = float(obj)
        return 0 if (_math.isnan(f) or _math.isinf(f)) else f
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.bool_):
        return bool(obj)
    return obj

def sn(df):
    for c in df.select_dtypes(include='number').columns: df[c] = df[c].fillna(0)
    return df
def fy_start(ref=None):
    t = ref or pd.Timestamp.today()
    return pd.Timestamp(t.year if t.month >= 4 else t.year-1, 4, 1)
def pmask(df, period):
    today = pd.Timestamp.today().normalize()
    if period == 'YTD': return df['BILLDATE'] >= fy_start(today)
    if period == 'MTD': return df['BILLDATE'] >= today.replace(day=1)
    if period == 'WTD': return df['BILLDATE'] >= (today - pd.Timedelta(days=today.dayofweek))
    return pd.Series(True, index=df.index)
def lymask(df, period):
    today = pd.Timestamp.today().normalize()
    if period == 'YTD': s=fy_start(today)-pd.DateOffset(years=1); e=today-pd.DateOffset(years=1)
    elif period == 'MTD': s=today.replace(day=1)-pd.DateOffset(years=1); e=today-pd.DateOffset(years=1)
    elif period == 'WTD':
        ws=today-pd.Timedelta(days=today.dayofweek)
        s=ws-pd.DateOffset(years=1); e=today-pd.DateOffset(years=1)
    else: return pd.Series(False, index=df.index)
    return (df['BILLDATE']>=s) & (df['BILLDATE']<=e)

def run_pipeline():
    global _running, _ts, _progress
    _running=True; _progress="loading SALES…"; t0=time.time()
    log.info("=== Pipeline START ===")

    sales = qry(Q_SALES, "SALES")
    _progress = "loading TARGET…"; tgt = qry(Q_TARGET, "TARGET")
    _progress = "loading STOCK…";  stk = qry(Q_STOCK,  "STOCK")
    _progress = "loading SSG…";    ssg = qry(Q_SSG,    "SSG")

    if sales.empty:
        log.warning("SALES empty"); _running=False; _progress="error"; return {}

    _progress = "processing…"

    # ── normalize columns
    for df in [sales, tgt, stk, ssg]:
        if not df.empty: df.columns = [c.upper() for c in df.columns]

    # ── SALES: cast types, compute GM
    for c in ['BILLDATE','BILLMONTH','WEEK']:
        sales[c] = pd.to_datetime(sales[c], errors='coerce')
    for c in ['BILLQTY','NETAMT','TAXAMT','COSTAMT']:
        if c in sales.columns:
            sales[c] = pd.to_numeric(sales[c], errors='coerce').fillna(0).astype('float32')
    sales['STORE_NAME'] = sales['STORE_NAME'].fillna('Unknown').astype(str)
    sales['DEPARTMENT'] = sales['DEPARTMENT'].fillna('Unknown').astype(str)
    sales['GROSS']    = (sales['NETAMT'] - sales['TAXAMT']).clip(lower=0)
    sales['GM_VALUE'] = (sales['NETAMT'] - sales['TAXAMT'] - sales['COSTAMT']).clip(lower=0)
    sales['GM_PCT']   = np.where(sales['GROSS']>0, sales['GM_VALUE']/sales['GROSS']*100, 0)

    # ── TARGET: cast
    if not tgt.empty:
        for c in ['BILLDATE','BILLMONTH','WEEK']:
            if c in tgt.columns: tgt[c] = pd.to_datetime(tgt[c], errors='coerce')
        for c in ['TGT_QTY','TGT_VAL']:
            if c in tgt.columns: tgt[c] = pd.to_numeric(tgt[c], errors='coerce').fillna(0)

    # ── STOCK: cast
    if not stk.empty:
        for c in ['BILLDATE','BILLMONTH','WEEK']:
            if c in stk.columns: stk[c] = pd.to_datetime(stk[c], errors='coerce')
        for c in ['TOTAL_STK_Q','TOTAL_STK_V']:
            if c in stk.columns: stk[c] = pd.to_numeric(stk[c], errors='coerce').fillna(0)

    # ── SSG: cast numeric columns
    if not ssg.empty:
        for c in ['BILLDATE','BILLMONTH','WEEK']:
            if c in ssg.columns: ssg[c] = pd.to_datetime(ssg[c], errors='coerce')
        ssg_num = [c for c in ssg.columns if c not in ['STORE_NAME','DEPARTMENT','CMP','BILLDATE','BILLMONTH','WEEK']]
        for c in ssg_num:
            ssg[c] = pd.to_numeric(ssg[c], errors='coerce').fillna(0)

    log.info(f"Rows: sales={len(sales):,} tgt={len(tgt):,} stk={len(stk):,} ssg={len(ssg):,}")

    s = {}
    today = pd.Timestamp.today().normalize()

    # Active stores from SALES distinct
    active_stores = sorted(sales['STORE_NAME'].unique().tolist())
    active_count  = len(active_stores)
    s['active_store_count'] = active_count

    s['filters'] = {
        'stores':   active_stores,
        'depts':    sorted(sales['DEPARTMENT'].unique().tolist()),
        'date_min': str(sales['BILLDATE'].min().date()),
        'date_max': str(sales['BILLDATE'].max().date()),
        'months':   sorted([x.strftime("%b'%y") for x in sales['BILLMONTH'].dropna().unique()]),
    }

    # ── KPI helper
    def make_kpi(ty, ly, t_rows=None):
        net   = float(ty['NETAMT'].sum())
        gm    = float(ty['GM_VALUE'].sum())
        gross = float(ty['GROSS'].sum())
        qty   = float(ty['BILLQTY'].sum())
        ly_net   = float(ly['NETAMT'].sum())
        ly_gm    = float(ly['GM_VALUE'].sum())
        ly_gross = float(ly['GROSS'].sum())
        tgt_val  = 0
        if t_rows is not None and not t_rows.empty and 'TGT_VAL' in t_rows.columns:
            tgt_val = float(t_rows['TGT_VAL'].sum())
        stores_n = int(ty['STORE_NAME'].nunique())
        return {
            'net':    round(net,0), 'gm': round(gm,0), 'gross': round(gross,0),
            'gm_pct': round(gm/gross*100 if gross>0 else 0, 2),
            'qty':    round(qty,0), 'tgt': round(tgt_val,0),
            'ach_pct':round(net/tgt_val*100 if tgt_val>0 else 0, 2),
            'ly_net': round(ly_net,0),
            'ly_gm_pct': round(ly_gm/ly_gross*100 if ly_gross>0 else 0, 2),
            'yoy':    round((net-ly_net)/ly_net*100 if ly_net>0 else 0, 2),
            'gm_yoy': round((gm-ly_gm)/ly_gm*100 if ly_gm>0 else 0, 2),
            'stores': stores_n,
            'ly_qty': round(float(ly['BILLQTY'].sum()) if 'BILLQTY' in ly.columns else 0, 0),
        }

    # ── KPIs per period
    for p in ['WTD','MTD','YTD']:
        ty = sales[pmask(sales,p)]; ly = sales[lymask(sales,p)]
        t_r = tgt[pmask(tgt,p)] if not tgt.empty and 'BILLDATE' in tgt.columns else pd.DataFrame()
        s[f'kpi_{p}'] = make_kpi(ty, ly, t_r)

    # ── Monthly trend
    mly = sales.groupby('BILLMONTH', observed=True).agg(
        NET=('NETAMT','sum'), GM=('GM_VALUE','sum'), GROSS=('GROSS','sum'), QTY=('BILLQTY','sum')
    ).reset_index()
    mly = sn(mly); mly['GM_PCT'] = np.where(mly['GROSS']>0, mly['GM']/mly['GROSS']*100, 0)
    if not tgt.empty and 'BILLMONTH' in tgt.columns:
        t_m = tgt.groupby('BILLMONTH', observed=True)['TGT_VAL'].sum().reset_index()
        mly = mly.merge(t_m, on='BILLMONTH', how='left'); mly['TGT_VAL'] = mly['TGT_VAL'].fillna(0)
        mly['ACH_PCT'] = np.where(mly['TGT_VAL']>0, mly['NET']/mly['TGT_VAL']*100, 0)
    else: mly['TGT_VAL']=0; mly['ACH_PCT']=0
    mly['BILLMONTH'] = mly['BILLMONTH'].dt.strftime("%b'%y")
    s['monthly'] = sr(mly.round(2).to_dict('records'))

    # ── Weekly last 12 weeks
    weekly = []
    for i in range(12, 0, -1):
        ws = today - pd.Timedelta(days=today.dayofweek + 7*(i-1))
        we = min(ws + pd.Timedelta(days=6), today)
        tw = sales[(sales['BILLDATE']>=ws) & (sales['BILLDATE']<=we)]
        lw = sales[(sales['BILLDATE']>=(ws-pd.DateOffset(years=1))) & (sales['BILLDATE']<=(we-pd.DateOffset(years=1)))]
        net=float(tw['NETAMT'].sum()); gm=float(tw['GM_VALUE'].sum())
        gross=float(tw['GROSS'].sum()); ly_n=float(lw['NETAMT'].sum())
        weekly.append({'label':f"W{ws.isocalendar().week} {ws.strftime('%d%b')}",
            'net':round(net,0),'gm':round(gm,0),'qty':round(float(tw['BILLQTY'].sum()),0),
            'gm_pct':round(gm/gross*100 if gross>0 else 0,2),
            'ly_net':round(ly_n,0),'yoy':round((net-ly_n)/ly_n*100 if ly_n>0 else 0,2)})
    s['weekly'] = weekly

    # ── SSG from SSG_DASHBOARD
    # New schema: CY_SALES, LY_SALES, SSG_SALES, SSG_QTY, CY_MARGIN_PCT, LY_MARGIN_PCT, CMP
    if not ssg.empty and 'CY_SALES' in ssg.columns:
        # Monthly SSG trend — use BILLMONTH + CY_SALES/LY_SALES
        if 'BILLMONTH' in ssg.columns:
            ms = ssg.groupby('BILLMONTH', observed=True).agg(
                CY=('CY_SALES','sum'), LY=('LY_SALES','sum')).reset_index()
            ms = sn(ms)
            ms['ssg'] = np.where(ms['LY']>0, (ms['CY']-ms['LY'])/ms['LY']*100, 0)
            ms['month'] = ms['BILLMONTH'].dt.strftime("%b'%y")
            ms['BILLMONTH'] = ms['month']   # alias for dashboard compatibility
            ms['SSG'] = ms['ssg']           # alias for dashboard compatibility
            s['monthly_ssg'] = sr(ms[['month','ssg','BILLMONTH','SSG','CY','LY']].round(2).to_dict('records'))
        else:
            s['monthly_ssg'] = []

        for p in ['WTD','MTD','YTD']:
            if 'BILLDATE' in ssg.columns:
                mask = pmask(ssg, p)
            else:
                mask = pd.Series(True, index=ssg.index)
            sub = ssg[mask]

            cy_tot = float(sub['CY_SALES'].sum())
            ly_tot = float(sub['LY_SALES'].sum())
            # SSG_SALES col: directly weighted average SSG
            # overall = sum(CY) / sum(LY) - 1
            overall_ssg = round((cy_tot - ly_tot) / ly_tot * 100 if ly_tot > 0 else 0, 2)

            # CY/LY margin pct weighted average
            cy_m_pct = round(float(sub['CY_MARGIN_PCT'].replace(0, np.nan).mean()) if 'CY_MARGIN_PCT' in sub.columns else 0, 2)
            ly_m_pct = round(float(sub['LY_MARGIN_PCT'].replace(0, np.nan).mean()) if 'LY_MARGIN_PCT' in sub.columns else 0, 2)

            # same_count = stores that have both CY and LY sales > 0
            if 'STORE_NAME' in sub.columns:
                store_grp = sub.groupby('STORE_NAME', observed=True).agg(CY=('CY_SALES','sum'), LY=('LY_SALES','sum')).reset_index()
                same_count = int(((store_grp['CY']>0) & (store_grp['LY']>0)).sum())
            else:
                same_count = 0

            # By store
            by_store = []
            if 'STORE_NAME' in sub.columns:
                bs = sub.groupby('STORE_NAME', observed=True).agg(
                    CY=('CY_SALES','sum'), LY=('LY_SALES','sum'),
                    CY_Q=('CY_QTY','sum'), LY_Q=('LY_QTY','sum'),
                    CY_M=('CY_MARGIN_PCT','mean'), LY_M=('LY_MARGIN_PCT','mean')
                ).reset_index()
                bs = sn(bs)
                bs['SSG_PCT']     = np.where(bs['LY']>0,   (bs['CY']-bs['LY'])/bs['LY']*100, 0)
                bs['SSG_QTY_PCT'] = np.where(bs['LY_Q']>0, (bs['CY_Q']-bs['LY_Q'])/bs['LY_Q']*100, 0)
                bs = bs.rename(columns={'LY':'LY_V'})  # keep CY as CY for dashboard
                by_store = sr(bs.sort_values('SSG_PCT', ascending=False).round(2).to_dict('records'))

            # By dept
            by_dept = []
            if 'DEPARTMENT' in sub.columns:
                bd = sub.groupby('DEPARTMENT', observed=True).agg(
                    CY=('CY_SALES','sum'), LY=('LY_SALES','sum'),
                    CY_Q=('CY_QTY','sum'), LY_Q=('LY_QTY','sum')
                ).reset_index()
                bd = sn(bd)
                bd['SSG_PCT']     = np.where(bd['LY']>0,   (bd['CY']-bd['LY'])/bd['LY']*100, 0)
                bd['SSG_QTY_PCT'] = np.where(bd['LY_Q']>0, (bd['CY_Q']-bd['LY_Q'])/bd['LY_Q']*100, 0)
                bd = bd.rename(columns={'LY':'LY_V'})  # keep CY as CY for dashboard
                by_dept = sr(bd.sort_values('SSG_PCT', ascending=False).round(2).to_dict('records'))

            # By CMP (2-year breakdown)
            by_cmp = {}
            if 'CMP' in sub.columns:
                for cmp_val in sub['CMP'].dropna().unique():
                    sc = sub[sub['CMP']==cmp_val]
                    cy_c = float(sc['CY_SALES'].sum()); ly_c = float(sc['LY_SALES'].sum())
                    by_cmp[str(cmp_val)] = round((cy_c-ly_c)/ly_c*100 if ly_c>0 else 0, 2)

            s[f'ssg_{p}'] = {
                'overall':      overall_ssg,
                'cy':           round(cy_tot, 0),   # dashboard reads .cy
                'ly':           round(ly_tot, 0),   # dashboard reads .ly
                'same_count':   same_count,          # dashboard reads .same_count
                'cy_margin_pct': cy_m_pct,
                'ly_margin_pct': ly_m_pct,
                'by_cmp':       by_cmp,
                'by_store':     by_store,            # each row: STORE_NAME, TY, LY_V, SSG_PCT, SSG_QTY_PCT
                'by_dept':      by_dept,             # each row: DEPARTMENT, TY, LY_V, SSG_PCT
            }
    else:
        log.warning("SSG_DASHBOARD empty or missing CY_SALES column — SSG will be zero")
        for p in ['WTD','MTD','YTD']:
            s[f'ssg_{p}'] = {'overall':0,'ty':0,'ly':0,'same_count':0,'by_cmp':{},'by_store':[],'by_dept':[]}
        s['monthly_ssg'] = []

    # ── Store × Dept SGM (with sell-thru from stock)
    for p in ['WTD','MTD','YTD']:
        ty = sales[pmask(sales,p)]
        sd = ty.groupby(['STORE_NAME','DEPARTMENT'], observed=True).agg(
            NETAMT=('NETAMT','sum'), GM_VAL=('GM_VALUE','sum'), GROSS=('GROSS','sum'),
            COSTAMT=('COSTAMT','sum'), TAXAMT=('TAXAMT','sum'), BILLQTY=('BILLQTY','sum')
        ).reset_index()
        sd = sn(sd)
        sd['GM_PCT'] = np.where(sd['GROSS']>0, sd['GM_VAL']/sd['GROSS']*100, 0)
        # Merge target
        if not tgt.empty and 'BILLDATE' in tgt.columns:
            t_p = tgt[pmask(tgt,p)]
            t_sd = t_p.groupby(['STORE_NAME','DEPARTMENT'], observed=True)['TGT_VAL'].sum().reset_index()
            sd = sd.merge(t_sd, on=['STORE_NAME','DEPARTMENT'], how='left')
            sd['TGT_VAL'] = sd['TGT_VAL'].fillna(0)
        else:
            sd['TGT_VAL'] = 0
        sd['ACH_PCT'] = np.where(sd['TGT_VAL']>0, sd['NETAMT']/sd['TGT_VAL']*100, 0)
        # Merge stock → sell-thru
        if not stk.empty and 'BILLDATE' in stk.columns:
            stk_p = stk[pmask(stk,p)]
            stk_sd = stk_p.groupby(['STORE_NAME','DEPARTMENT'], observed=True)['TOTAL_STK_Q'].sum().reset_index()
            sd = sd.merge(stk_sd, on=['STORE_NAME','DEPARTMENT'], how='left')
            sd['TOTAL_STK_Q'] = sd['TOTAL_STK_Q'].fillna(0)
            sd['SELL_THRU'] = np.where(
                (sd['BILLQTY']+sd['TOTAL_STK_Q'])>0,
                sd['BILLQTY']/(sd['BILLQTY']+sd['TOTAL_STK_Q'])*100, 0
            ).clip(0, 100)
        else:
            sd['TOTAL_STK_Q']=0; sd['SELL_THRU']=0
        s[f'sgm_{p}'] = sr(sd.sort_values('NETAMT', ascending=False).round(2).to_dict('records'))

    # ── Store rollup
    for p in ['WTD','MTD','YTD']:
        ty = sales[pmask(sales,p)]; ly = sales[lymask(sales,p)]
        st = ty.groupby('STORE_NAME', observed=True).agg(
            NETAMT=('NETAMT','sum'), GM_VAL=('GM_VALUE','sum'), GROSS=('GROSS','sum'),
            BILLQTY=('BILLQTY','sum')
        ).reset_index()
        ly_s = ly.groupby('STORE_NAME', observed=True)['NETAMT'].sum().reset_index(name='NET_LY')
        st = st.merge(ly_s, on='STORE_NAME', how='left'); st = sn(st)
        st['GM_PCT']  = np.where(st['GROSS']>0, st['GM_VAL']/st['GROSS']*100, 0)
        st['SSG_PCT'] = np.where(st['NET_LY']>0, (st['NETAMT']-st['NET_LY'])/st['NET_LY']*100, 0)
        # Overlay SSG from SSG table if available
        if not ssg.empty and 'CY_SALES' in ssg.columns and 'STORE_NAME' in ssg.columns:
            ssg_mask = pmask(ssg,p) if 'BILLDATE' in ssg.columns else pd.Series(True, index=ssg.index)
            ssg_st = ssg[ssg_mask].groupby('STORE_NAME', observed=True).agg(
                CY=('CY_SALES','sum'), LY=('LY_SALES','sum')).reset_index()
            ssg_st = sn(ssg_st)
            ssg_st['SSG_PCT2'] = np.where(ssg_st['LY']>0, (ssg_st['CY']-ssg_st['LY'])/ssg_st['LY']*100, 0)
            st = st.merge(ssg_st[['STORE_NAME','SSG_PCT2']], on='STORE_NAME', how='left')
            st['SSG_PCT'] = st['SSG_PCT2'].fillna(st['SSG_PCT'])
            st.drop(columns=['SSG_PCT2'], errors='ignore', inplace=True)
        # Target
        if not tgt.empty and 'BILLDATE' in tgt.columns:
            t_p = tgt[pmask(tgt,p)]
            t_st = t_p.groupby('STORE_NAME', observed=True)['TGT_VAL'].sum().reset_index()
            st = st.merge(t_st, on='STORE_NAME', how='left'); st['TGT_VAL'] = st['TGT_VAL'].fillna(0)
        else:
            st['TGT_VAL'] = 0
        st['ACH_PCT'] = np.where(st['TGT_VAL']>0, st['NETAMT']/st['TGT_VAL']*100, 0)
        # Sell-thru
        if not stk.empty and 'BILLDATE' in stk.columns:
            stk_p = stk[pmask(stk,p)]
            stk_st = stk_p.groupby('STORE_NAME', observed=True)['TOTAL_STK_Q'].sum().reset_index()
            st = st.merge(stk_st, on='STORE_NAME', how='left'); st['TOTAL_STK_Q'] = st['TOTAL_STK_Q'].fillna(0)
            st['SELL_THRU'] = np.where((st['BILLQTY']+st['TOTAL_STK_Q'])>0,
                st['BILLQTY']/(st['BILLQTY']+st['TOTAL_STK_Q'])*100, 0).clip(0,100)
        else:
            st['TOTAL_STK_Q']=0; st['SELL_THRU']=0
        s[f'store_{p}'] = sr(st.sort_values('NETAMT', ascending=False).round(2).to_dict('records'))

    # ── Dept rollup
    for p in ['WTD','MTD','YTD']:
        ty = sales[pmask(sales,p)]
        dt = ty.groupby('DEPARTMENT', observed=True).agg(
            NETAMT=('NETAMT','sum'), GM_VAL=('GM_VALUE','sum'), GROSS=('GROSS','sum'),
            BILLQTY=('BILLQTY','sum')
        ).reset_index()
        dt = sn(dt); dt['GM_PCT'] = np.where(dt['GROSS']>0, dt['GM_VAL']/dt['GROSS']*100, 0)
        if not tgt.empty and 'BILLDATE' in tgt.columns:
            t_p = tgt[pmask(tgt,p)]
            t_dt = t_p.groupby('DEPARTMENT', observed=True)['TGT_VAL'].sum().reset_index()
            dt = dt.merge(t_dt, on='DEPARTMENT', how='left'); dt['TGT_VAL'] = dt['TGT_VAL'].fillna(0)
        else:
            dt['TGT_VAL'] = 0
        dt['ACH_PCT'] = np.where(dt['TGT_VAL']>0, dt['NETAMT']/dt['TGT_VAL']*100, 0)
        # SSG by dept
        if not ssg.empty and 'CY_SALES' in ssg.columns and 'DEPARTMENT' in ssg.columns:
            ssg_mask = pmask(ssg,p) if 'BILLDATE' in ssg.columns else pd.Series(True, index=ssg.index)
            ssg_dt = ssg[ssg_mask].groupby('DEPARTMENT', observed=True).agg(CY=('CY_SALES','sum'), LY=('LY_SALES','sum')).reset_index()
            ssg_dt = sn(ssg_dt); ssg_dt['SSG_PCT'] = np.where(ssg_dt['LY']>0, (ssg_dt['CY']-ssg_dt['LY'])/ssg_dt['LY']*100, 0)
            dt = dt.merge(ssg_dt[['DEPARTMENT','SSG_PCT']], on='DEPARTMENT', how='left'); dt['SSG_PCT'] = dt['SSG_PCT'].fillna(0)
        else:
            dt['SSG_PCT'] = 0
        # Add SELL_THRU per dept from sgm data
        sm_d = {}
        for r in s.get(f'sgm_{p}', []):
            dn = r.get('DEPARTMENT', '?')
            sq = r.get('BILLQTY', 0); stq = r.get('TOTAL_STK_Q', 0)
            if dn not in sm_d: sm_d[dn] = {'SQ': 0, 'STQ': 0}
            sm_d[dn]['SQ'] += sq; sm_d[dn]['STQ'] += stq
        dt['SELL_THRU'] = dt['DEPARTMENT'].map(
            {k: round(v['SQ']/(v['SQ']+v['STQ'])*100 if (v['SQ']+v['STQ'])>0 else 0, 2)
             for k, v in sm_d.items()}
        ).fillna(0)
        s[f'dept_{p}'] = sr(dt.sort_values('NETAMT', ascending=False).round(2).to_dict('records'))

    # ── Target detail
    for p in ['MTD','YTD']:
        ty = sales[pmask(sales,p)]
        act = ty.groupby(['STORE_NAME','DEPARTMENT'], observed=True).agg(ACT=('NETAMT','sum')).reset_index()
        if not tgt.empty and 'BILLDATE' in tgt.columns:
            t_p = tgt[pmask(tgt,p)]
            tsd = t_p.groupby(['STORE_NAME','DEPARTMENT'], observed=True)['TGT_VAL'].sum().reset_index(name='TGT')
            tsd = tsd.merge(act, on=['STORE_NAME','DEPARTMENT'], how='left'); tsd['ACT'] = tsd['ACT'].fillna(0)
        else:
            tsd = act.rename(columns={'ACT':'ACT'}); tsd['TGT']=0
        tsd = sn(tsd)
        tsd['ACH_PCT'] = np.where(tsd['TGT']>0, tsd['ACT']/tsd['TGT']*100, 0)
        tsd['GAP'] = tsd['ACT'] - tsd['TGT']
        ta=float(tsd['ACT'].sum()); tt=float(tsd['TGT'].sum())
        s[f'tgt_{p}'] = sr(tsd.sort_values('TGT', ascending=False).round(2).to_dict('records'))
        s[f'tgt_kpi_{p}'] = {'total_act':round(ta,0),'total_tgt':round(tt,0),
            'ach_pct':round(ta/tt*100 if tt>0 else 0,2),'gap':round(ta-tt,0)}

    # ── Stock summaries
    if not stk.empty:
        for p in ['MTD','YTD']:
            sp = stk[pmask(stk,p)] if 'BILLDATE' in stk.columns else stk
            by_s = sp.groupby('STORE_NAME', observed=True).agg(STK_Q=('TOTAL_STK_Q','sum'), STK_V=('TOTAL_STK_V','sum')).reset_index()
            by_d = sp.groupby('DEPARTMENT', observed=True).agg(STK_Q=('TOTAL_STK_Q','sum'), STK_V=('TOTAL_STK_V','sum')).reset_index()
            s[f'stock_store_{p}'] = sr(sn(by_s).sort_values('STK_V', ascending=False).round(2).to_dict('records'))
            s[f'stock_dept_{p}']  = sr(sn(by_d).sort_values('STK_V', ascending=False).round(2).to_dict('records'))
    else:
        log.warning("STOCK_DASHBOARD empty — stock data unavailable")
        for p in ['MTD','YTD']:
            s[f'stock_store_{p}']=[]
            s[f'stock_dept_{p}']=[]

    # ── Sell-thru aggregates by store/dept
    for p in ['MTD','YTD']:
        rows_p = s.get(f'sgm_{p}', [])
        sm_s={}; sm_d={}
        for r in rows_p:
            sn_=r.get('STORE_NAME','?'); dn=r.get('DEPARTMENT','?')
            sq=r.get('BILLQTY',0); stq=r.get('TOTAL_STK_Q',0)
            if sn_ not in sm_s: sm_s[sn_]={'SQ':0,'STQ':0}
            sm_s[sn_]['SQ']+=sq; sm_s[sn_]['STQ']+=stq
            if dn not in sm_d: sm_d[dn]={'SQ':0,'STQ':0}
            sm_d[dn]['SQ']+=sq; sm_d[dn]['STQ']+=stq
        s[f'st_store_{p}'] = [{'STORE_NAME':k,'ST_PCT':round(v['SQ']/(v['SQ']+v['STQ'])*100 if (v['SQ']+v['STQ'])>0 else 0,2)} for k,v in sm_s.items()]
        s[f'st_dept_{p}']  = [{'DEPARTMENT':k,'ST_PCT':round(v['SQ']/(v['SQ']+v['STQ'])*100 if (v['SQ']+v['STQ'])>0 else 0,2)} for k,v in sm_d.items()]

    s['meta'] = {
        'loaded_at':  pd.Timestamp.now().isoformat(),
        'elapsed':    round(time.time()-t0, 1),
        'sales_rows': len(sales), 'tgt_rows': len(tgt),
        'stk_rows':   len(stk),  'ssg_rows': len(ssg),
        'fy_start':   str(fy_start(today).date()),
        'date_max':   str(sales['BILLDATE'].max().date()),
        'active_stores': active_count,
    }
    del sales, tgt, stk, ssg; gc.collect()
    log.info(f"=== Pipeline DONE {time.time()-t0:.1f}s ===")
    _running=False; _progress="done"; _ts=time.time()
    return s

def _run_bg():
    global _running, _progress
    try:
        d = run_pipeline()
        if d:
            with _lock: _S.update(d)
            threading.Thread(target=save_s, daemon=True).start()
            log.info("Pipeline complete ✅")
    except Exception as e:
        log.error(f"Pipeline error: {e}"); _running=False; _progress="error"

def get_s():
    if not _S.get('meta') and not _running:
        threading.Thread(target=_run_bg, daemon=True).start()
    return _S

# ── FASTAPI APP ───────────────────────────────────────────
# Use custom JSON encoder that handles NaN/Inf safely
from fastapi.responses import JSONResponse as _JSONResponse
class NaNSafeResponse(_JSONResponse):
    def render(self, content) -> bytes:
        return json.dumps(content, cls=SafeJSONEncoder,
                         allow_nan=False, ensure_ascii=False,
                         separators=(",",":")).encode("utf-8")

app = FastAPI(title="CityKart v7.1", default_response_class=NaNSafeResponse)
@app.get("/")
def home():
    return FileResponse("ck_retail_dashboard.html")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

class LoginReq(BaseModel):
    username: str; password: str

class ChangePwReq(BaseModel):
    username: str; old_password: str; new_password: str

@app.post("/api/auth/change-password")
def change_password(req: ChangePwReq):
    u = USERS.get(req.username.lower())
    if not u or u['password'] != req.old_password:
        raise HTTPException(401, "Invalid current password")
    if len(req.new_password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")
    USERS[req.username.lower()]['password'] = req.new_password
    # Save to local file so it persists
    import json as _json
    pw_file = 'ck_passwords.json'
    try:
        pw_data = {}
        try:
            with open(pw_file) as f: pw_data = _json.load(f)
        except: pass
        pw_data[req.username.lower()] = req.new_password
        with open(pw_file, 'w') as f: _json.dump(pw_data, f, indent=2)
    except Exception as e:
        log.warning(f"Could not save password: {e}")
    return {"ok": True, "message": "Password changed successfully"}

@app.post("/api/auth/login")
def login(req: LoginReq):
    u = USERS.get(req.username.lower())
    if not u or u['password'] != req.password: raise HTTPException(401,"Invalid credentials")
    return {"token": make_token(req.username.lower()),
            "role": u['role'], "name": u['name'],
            "permissions": ROLE_PERMS[u['role']]}

@app.get("/api/auth/me")
def auth_me(user: dict = Depends(get_user)):
    return {"sub":user.get("sub"),"role":user.get("role"),"name":user.get("name"),"perms":user.get("perms",{})}

@app.get("/api/health")
def health(user: dict = Depends(get_user_or_guest)):
    loaded = bool(_S.get('meta'))
    if not loaded and not _running: threading.Thread(target=_run_bg, daemon=True).start()
    return {"ok":True, "db":"snowflake", "loaded":loaded, "running":_running,
            "progress":_progress, "meta":_S.get('meta',{})}

@app.get("/api/refresh")
def do_refresh(user: dict = Depends(get_user)):
    if not user.get('perms',{}).get('refresh'): raise HTTPException(403,"No permission")
    threading.Thread(target=lambda:[_S.clear(),_run_bg()], daemon=True).start()
    return {"ok":True}

EK={'net':0,'gm':0,'gross':0,'gm_pct':0,'qty':0,'tgt':0,'ach_pct':0,'ly_net':0,'ly_gm_pct':0,'yoy':0,'gm_yoy':0,'stores':0}
ET={'total_act':0,'total_tgt':0,'ach_pct':0,'gap':0}

@app.get("/api/overview")
def overview(period:str="MTD", user:dict=Depends(get_user_or_guest)):
    s=get_s(); perms=user.get('perms',{})
    ssg_all={}
    for p in ['WTD','MTD','YTD']:
        sg=s.get(f'ssg_{p}',{})
        # Always include overall/ty/ly/same_count so dashboard can render
        entry={k:v for k,v in sg.items() if k not in ('by_store','by_dept')}
        if not perms.get('ssg'): entry={k:None for k in entry}
        ssg_all[p]=entry
    return dc({
        "kpis":            {p:{**EK,**s.get(f'kpi_{p}',{})} for p in ['WTD','MTD','YTD']},
        "monthly":         s.get('monthly',[]),
        "weekly":          s.get('weekly',[]),
        "monthly_ssg":     s.get('monthly_ssg',[]) if perms.get('ssg') else [],
        "filters":         {'stores':[],'depts':[],'date_min':'','date_max':'','months':[],'**':None,**s.get('filters',{})},
        "meta":            s.get('meta',{}),
        "ssg_all":         ssg_all,
        "tgt_kpi":         {p:{**ET,**s.get(f'tgt_kpi_{p}',{})} for p in ['MTD','YTD']} if perms.get('target') else {p:ET for p in ['MTD','YTD']},
        "data_loaded":     bool(s.get('meta')),
        "pipeline_running":_running,
        "pipeline_progress":_progress,
        "active_store_count": s.get('active_store_count',0),
        "permissions":     perms,
    })

@app.get("/api/stores/all-metrics")
def stores_all(period:str="MTD", search:Optional[str]=None, sort:str="NETAMT", page:int=1, size:int=100, stores:Optional[str]=None, user:dict=Depends(get_user_or_guest)):
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    perms=user.get('perms',{})
    recs=[dict(r) for r in s.get(f'store_{p}',[])]
    for r in recs:
        if not perms.get('cost'): [r.pop(k,None) for k in ['GM_VAL','GROSS']]
        if not perms.get('target'): [r.pop(k,None) for k in ['TGT_VAL','ACH_PCT']]
        if not perms.get('ssg'): r.pop('SSG_PCT',None)
    if search: recs=[r for r in recs if search.lower() in (r.get('STORE_NAME','') or '').lower()]
    if stores: sl=set(stores.split('|')); recs=[r for r in recs if r.get('STORE_NAME','') in sl]
    try: recs=sorted(recs,key=lambda r:-(r.get(sort,0) or 0))
    except: pass
    # Compute totals from ALL filtered records (before pagination)
    all_net = round(sum(r.get('NETAMT',0) or 0 for r in recs), 0)
    all_gm  = round(sum(r.get('GM_VAL',0) or 0 for r in recs), 0)
    all_gr  = round(sum(r.get('GROSS',0) or 0 for r in recs), 0)
    all_tgt = round(sum(r.get('TGT_VAL',0) or 0 for r in recs), 0)
    all_qty = round(sum(r.get('BILLQTY',0) or 0 for r in recs), 0)
    all_st  = round(sum(r.get('SELL_THRU',0) or 0 for r in recs)/len(recs) if recs else 0, 2)
    return {"period":p,"total":len(recs),"records":recs[(page-1)*size:page*size],
            "totals":{"net":all_net,"gm":all_gm,"gross":all_gr,"tgt":all_tgt,"qty":all_qty,"st":all_st,
                      "gm_pct":round(all_gm/all_gr*100 if all_gr>0 else 0,2)}}

@app.get("/api/stores/kpi")
def store_kpi(store:str, period:str="MTD", user:dict=Depends(get_user_or_guest)):
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    perms=user.get('perms',{})
    rows=[r for r in s.get(f'sgm_{p}',[]) if r.get('STORE_NAME','')==store]
    if not rows: return {"store":store,"period":p,"kpis":EK,"depts":[]}
    net=sum(r.get('NETAMT',0) for r in rows); gm=sum(r.get('GM_VAL',0) for r in rows)
    gross=sum(r.get('GROSS',0) for r in rows); qty=sum(r.get('BILLQTY',0) for r in rows)
    tgt=sum(r.get('TGT_VAL',0) for r in rows) if perms.get('target') else 0
    kpi={**EK,'net':round(net,0),'gm':round(gm,0),'gross':round(gross,0),
         'gm_pct':round(gm/gross*100 if gross>0 else 0,2),'qty':round(qty,0),
         'tgt':round(tgt,0),'ach_pct':round(net/tgt*100 if tgt>0 else 0,2),'stores':1}
    if not perms.get('cost'): [kpi.pop(k,None) for k in ['gm','gross']]
    return {"store":store,"period":p,"kpis":kpi,"depts":rows}

@app.get("/api/depts/kpi")
def dept_kpi(dept:str, period:str="MTD", user:dict=Depends(get_user_or_guest)):
    """Department KPI popup: shows all stores that carry this dept."""
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    perms=user.get('perms',{})
    rows=[r for r in s.get(f'sgm_{p}',[]) if r.get('DEPARTMENT','')==dept]
    if not rows: return {"dept":dept,"period":p,"kpis":EK,"stores":[]}
    net=sum(r.get('NETAMT',0) for r in rows)
    gm=sum(r.get('GM_VAL',0) for r in rows)
    gross=sum(r.get('GROSS',0) for r in rows)
    qty=sum(r.get('BILLQTY',0) for r in rows)
    tgt=sum(r.get('TGT_VAL',0) for r in rows) if perms.get('target') else 0
    sq=sum(r.get('BILLQTY',0) for r in rows)
    stq=sum(r.get('TOTAL_STK_Q',0) for r in rows)
    st_pct=round(sq/(sq+stq)*100 if (sq+stq)>0 else 0, 2)
    kpi={**EK,'net':round(net,0),'gm':round(gm,0),'gross':round(gross,0),
         'gm_pct':round(gm/gross*100 if gross>0 else 0,2),'qty':round(qty,0),
         'tgt':round(tgt,0),'ach_pct':round(net/tgt*100 if tgt>0 else 0,2),
         'stores':len(set(r.get('STORE_NAME','') for r in rows)),'sell_thru':st_pct}
    if not perms.get('cost'): [kpi.pop(k,None) for k in ['gm','gross']]
    store_rows=sorted(rows,key=lambda r:-(r.get('NETAMT',0) or 0))
    return dc({"dept":dept,"period":p,"kpis":kpi,"stores":store_rows})

@app.get("/api/depts/all-metrics")
def depts_all(period:str="MTD", search:Optional[str]=None, sort:str="NETAMT", page:int=1, size:int=100, depts:Optional[str]=None, user:dict=Depends(get_user_or_guest)):
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    perms=user.get('perms',{})
    recs=[dict(r) for r in s.get(f'dept_{p}',[])]
    for r in recs:
        if not perms.get('cost'): [r.pop(k,None) for k in ['GM_VAL','GROSS']]
        if not perms.get('target'): [r.pop(k,None) for k in ['TGT_VAL','ACH_PCT']]
        if not perms.get('ssg'): r.pop('SSG_PCT',None)
    if search: recs=[r for r in recs if search.lower() in (r.get('DEPARTMENT','') or '').lower()]
    if depts: dl=set(depts.split('|')); recs=[r for r in recs if r.get('DEPARTMENT','') in dl]
    try: recs=sorted(recs,key=lambda r:-(r.get(sort,0) or 0))
    except: pass
    # Compute totals from ALL filtered records (before pagination)
    all_net = round(sum(r.get('NETAMT',0) or 0 for r in recs), 0)
    all_gm  = round(sum(r.get('GM_VAL',0) or 0 for r in recs), 0)
    all_gr  = round(sum(r.get('GROSS',0) or 0 for r in recs), 0)
    all_tgt = round(sum(r.get('TGT_VAL',0) or 0 for r in recs), 0)
    all_qty = round(sum(r.get('BILLQTY',0) or 0 for r in recs), 0)
    all_st  = round(sum(r.get('SELL_THRU',0) or 0 for r in recs)/len(recs) if recs else 0, 2)
    return {"period":p,"total":len(recs),"records":recs[(page-1)*size:page*size],
            "totals":{"net":all_net,"gm":all_gm,"gross":all_gr,"tgt":all_tgt,"qty":all_qty,"st":all_st,
                      "gm_pct":round(all_gm/all_gr*100 if all_gr>0 else 0,2)}}

@app.get("/api/sales-gm")
def sales_gm(period:str="MTD", store:Optional[str]=None, dept:Optional[str]=None, stores:Optional[str]=None, depts:Optional[str]=None, page:int=1, size:int=100, user:dict=Depends(get_user_or_guest)):
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    recs=[dict(r) for r in s.get(f'sgm_{p}',[])]
    if store: recs=[r for r in recs if r.get('STORE_NAME','')==store]
    elif stores: sl=set(stores.split('|')); recs=[r for r in recs if r.get('STORE_NAME','') in sl]
    if dept:  recs=[r for r in recs if r.get('DEPARTMENT','')==dept]
    elif depts: dl=set(depts.split('|')); recs=[r for r in recs if r.get('DEPARTMENT','') in dl]
    perms=user.get('perms',{})
    if not perms.get('cost'):
        for r in recs: [r.pop(k,None) for k in ['COSTAMT','GM_VAL','GROSS']]
    # Compute totals from ALL filtered records (before pagination)
    all_net = round(sum(r.get('NETAMT',0) or 0 for r in recs), 0)
    all_gm  = round(sum(r.get('GM_VAL',0) or 0 for r in recs), 0)
    all_gr  = round(sum(r.get('GROSS',0) or 0 for r in recs), 0)
    all_tgt = round(sum(r.get('TGT_VAL',0) or 0 for r in recs), 0)
    all_qty = round(sum(r.get('BILLQTY',0) or 0 for r in recs), 0)
    all_st  = round(sum(r.get('SELL_THRU',0) or 0 for r in recs)/len(recs) if recs else 0, 2)
    return {"period":p,"total":len(recs),"records":recs[(page-1)*size:page*size],
            "totals":{"net":all_net,"gm":all_gm,"gross":all_gr,"tgt":all_tgt,"qty":all_qty,"st":all_st,
                      "gm_pct":round(all_gm/all_gr*100 if all_gr>0 else 0,2)}}

@app.get("/api/ssg")
def ssg_ep(period:str="MTD", user:dict=Depends(get_user_or_guest)):
    if not user.get('perms',{}).get('ssg'): raise HTTPException(403,"No access to SSG data")
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    # monthly_trend: ensure dashboard-compatible format {month, ssg}
    mly=s.get('monthly_ssg',[])
    return {"period":p, "data":s.get(f'ssg_{p}',{}), "monthly_trend":mly}

@app.get("/api/target")
def target_ep(period:str="MTD", store:Optional[str]=None, dept:Optional[str]=None, stores:Optional[str]=None, depts:Optional[str]=None, page:int=1, size:int=100, user:dict=Depends(get_user_or_guest)):
    if not user.get('perms',{}).get('target'): raise HTTPException(403,"No access to targets")
    s=get_s(); p='YTD' if period.upper()=='YTD' else 'MTD'
    recs=s.get(f'tgt_{p}',[])
    if store: recs=[r for r in recs if r.get('STORE_NAME','')==store]
    elif stores: sl=set(stores.split('|')); recs=[r for r in recs if r.get('STORE_NAME','') in sl]
    if dept:  recs=[r for r in recs if r.get('DEPARTMENT','')==dept]
    return {"period":p,"kpis":s.get(f'tgt_kpi_{p}',ET),"total":len(recs),"records":recs[(page-1)*size:page*size]}

@app.get("/api/sell-thru")
def sell_thru(period:str="MTD", store:Optional[str]=None, dept:Optional[str]=None, stores:Optional[str]=None, depts:Optional[str]=None, page:int=1, size:int=100, user:dict=Depends(get_user_or_guest)):
    s=get_s(); p='YTD' if period.upper()=='YTD' else 'MTD'
    rows=s.get(f'sgm_{p}',[])
    if store: rows=[r for r in rows if r.get('STORE_NAME','')==store]
    elif stores: sl=set(stores.split('|')); rows=[r for r in rows if r.get('STORE_NAME','') in sl]
    if dept:  rows=[r for r in rows if r.get('DEPARTMENT','')==dept]
    elif depts: dl=set(depts.split('|')); rows=[r for r in rows if r.get('DEPARTMENT','') in dl]
    return {"period":p,"total":len(rows),"records":rows[(page-1)*size:page*size],
            "by_store":s.get(f'st_store_{p}',[]),"by_dept":s.get(f'st_dept_{p}',[])}

@app.get("/api/stock")
def stock_ep(period:str="MTD", user:dict=Depends(get_user_or_guest)):
    if not user.get('perms',{}).get('stock'): raise HTTPException(403,"No access to stock")
    s=get_s(); p='YTD' if period.upper()=='YTD' else 'MTD'
    return {
        "period":p,
        "by_store":s.get(f'stock_store_{p}',[]),
        "by_dept": s.get(f'stock_dept_{p}',[]),
        "loaded":  len(s.get(f'stock_store_{p}',[])) > 0,
    }

@app.get("/api/download/{tab}")
def download(tab:str, period:str="MTD", store:Optional[str]=None, dept:Optional[str]=None, stores:Optional[str]=None, depts:Optional[str]=None,
            token:Optional[str]=None, user:dict=Depends(get_user_or_guest)):
    # Accept token as query param for window.open() compatibility
    if token:
        from fastapi.security import HTTPAuthorizationCredentials as HAC
        p=verify_token(token)
        if p: user=p
    if not user.get('perms',{}).get('download'): raise HTTPException(403,"Download not permitted for your role")
    s=get_s(); p=period.upper() if period.upper() in ('WTD','MTD','YTD') else 'MTD'
    mp = {'sgm':f'sgm_{p}','tgt':f'tgt_{p}','stores':f'store_{p}','depts':f'dept_{p}',
          'ssg_store':f'ssg_{p}','ssg_dept':f'ssg_{p}','stock_store':f'stock_store_{p}','stock_dept':f'stock_dept_{p}'}
    key = mp.get(tab, f'sgm_{p}')
    if 'ssg_store' == tab: recs = s.get(key,{}).get('by_store',[])
    elif 'ssg_dept' == tab: recs = s.get(key,{}).get('by_dept',[])
    else: recs = s.get(key,[])
    if store: recs=[r for r in recs if r.get('STORE_NAME','')==store]
    elif stores: sl=set(stores.split('|')); recs=[r for r in recs if r.get('STORE_NAME','') in sl]
    if dept:  recs=[r for r in recs if r.get('DEPARTMENT','')==dept]
    if not recs: raise HTTPException(404,"No data")
    buf=io.StringIO(); w=csv.DictWriter(buf,fieldnames=list(recs[0].keys()))
    w.writeheader(); w.writerows(recs); buf.seek(0)
    return StreamingResponse(io.BytesIO(buf.getvalue().encode()), media_type="text/csv",
        headers={"Content-Disposition":f"attachment; filename=ck_{tab}_{p}.csv"})

class ChatReq(BaseModel):
    message: str; period: str="MTD"; context: Optional[str]="overview"

@app.post("/api/chat")
async def chat(req: ChatReq, user: dict=Depends(get_user_or_guest)):
    if not user.get('perms',{}).get('ai'): raise HTTPException(403,"AI not available for your role")
    try: import anthropic
    except: raise HTTPException(500,"pip install anthropic")
    key = CLAUDE_KEY or os.environ.get("ANTHROPIC_API_KEY","")
    if not key: raise HTTPException(500,"No API key")
    s=get_s(); p=req.period.upper()
    k=s.get(f'kpi_{p}',EK)
    ssg=s.get(f'ssg_{p}',{})
    tgt_kpi=s.get(f'tgt_kpi_{p}' if p!='WTD' else 'tgt_kpi_MTD',ET)
    perms=user.get('perms',{})
    top_stores=s.get(f'store_{p}',[])[:5]
    top_depts=s.get(f'dept_{p}',[])[:5]
    mly=s.get('monthly',[])
    ssg_top=(ssg.get('by_store') or ssg.get('by_dept') or [])[:5]
    stock_top=s.get(f'stock_store_MTD',[])[:5]
    filters=s.get('filters',{})

    sys_prompt=f"""You are CityKart's Expert AI Retail Analyst — India's leading retail intelligence assistant.

You have REAL-TIME access to data from 4 Snowflake tables: SALES_DASHBOARD, TARGET_DASHBOARD, STOCK_DASHBOARD, SSG_DASHBOARD.

━━━━━━━━ LIVE SNAPSHOT ({p} · {date.today()}) ━━━━━━━━
👤 User: {user.get('name','')} [{user.get('role','').upper()}]
🏪 Active Stores: {s.get('active_store_count',0)} | Total SKUs tracked

📊 SALES PERFORMANCE:
   Net Sales:   ₹{k.get('net',0)/10000000:.2f}Cr
   LY Net:      ₹{k.get('ly_net',0)/10000000:.2f}Cr
   YoY Growth:  {k.get('yoy',0):+.1f}%
   Units Sold:  {k.get('qty',0):,.0f}
   GM%:         {k.get('gm_pct',0):.1f}% (LY {k.get('ly_gm_pct',0):.1f}%)
   GM Amount:   ₹{k.get('gm',0)/10000000:.2f}Cr

{('📎 TARGET ACHIEVEMENT:' + chr(10) + '   Target:  ₹' + str(round(tgt_kpi.get('total_tgt',0)/10000000,2)) + 'Cr' + chr(10) + '   Actual:  ₹' + str(round(tgt_kpi.get('total_act',0)/10000000,2)) + 'Cr' + chr(10) + '   Ach%:    ' + str(round(tgt_kpi.get('ach_pct',0),1)) + '%' + chr(10) + '   Gap:     ₹' + str(round(tgt_kpi.get('gap',0)/10000000,2)) + 'Cr') if perms.get('target') else ''}

{('📈 SAME STORE GROWTH (2-YEAR):' + chr(10) + '   Overall SSG:  ' + str(ssg.get('overall',0)) + '%' + chr(10) + '   CY Sales:    ₹' + str(round(ssg.get('ty',0)/10000000,2)) + 'Cr' + chr(10) + '   LY Sales:    ₹' + str(round(ssg.get('ly',0)/10000000,2)) + 'Cr' + chr(10) + '   Same Stores: ' + str(ssg.get('same_count',0)) + chr(10) + '   By Period:   ' + json.dumps(ssg.get('by_cmp',{}))) if perms.get('ssg') else ''}

🏪 TOP 5 STORES ({p}):
{chr(10).join([f"   {i+1}. {r.get('STORE_NAME','?'):30s} Net:₹{r.get('NETAMT',0)/100000:.0f}L  GM:{r.get('GM_PCT',0):.1f}%  SSG:{r.get('SSG_PCT',0):+.1f}%  Ach:{r.get('ACH_PCT',0):.0f}%" for i,r in enumerate(top_stores)])}

🏷 TOP 5 DEPARTMENTS ({p}):
{chr(10).join([f"   {i+1}. {r.get('DEPARTMENT','?'):25s} Net:₹{r.get('NETAMT',0)/100000:.0f}L  GM:{r.get('GM_PCT',0):.1f}%  Ach:{r.get('ACH_PCT',0):.0f}%" for i,r in enumerate(top_depts)])}

{('📈 TOP SSG STORES: ' + ' | '.join([s.get('STORE_NAME','?')[:12]+': '+('+' if (s.get('SSG_PCT',0) or 0)>=0 else '')+str(round(s.get('SSG_PCT',0) or 0,1))+'%' for s in ssg_top[:5]])) if perms.get('ssg') and ssg_top else ''}

{('🏭 STOCK TOP 5: ' + ' | '.join([r.get('STORE_NAME','?')[:12]+': ₹'+str(round(r.get('STK_V',0)/100000,0))+'L' for r in stock_top[:5]])) if perms.get('stock') and stock_top else ''}

📅 LAST 3 MONTHS:
{chr(10).join([f"   {r.get('BILLMONTH','?'):10s}  Net:₹{r.get('NET',0)/100000:.0f}L  GM:{r.get('GM_PCT',0):.1f}%  Ach:{r.get('ACH_PCT',0):.0f}%" for r in mly[-3:]])}

━━━━━━━━ FORMULAS ━━━━━━━━
• GM% = (NETAMT − TAXAMT − COSTAMT) / (NETAMT − TAXAMT) × 100
• Sell-Thru% = Sales Qty / (Sales Qty + Closing Stock) × 100
• SSG = 2-year comparison using DATE_MAP (FY23-24 vs FY25-26 AND FY24-25 vs FY25-26)
• ACH% = Net Sales / Target × 100

━━━━━━━━ YOUR ROLE ━━━━━━━━
You are highly knowledgeable about Indian retail. Provide:
1. Direct answers with specific ₹L/Cr numbers from the data above
2. Actionable recommendations (what to DO, not just what is happening)
3. Pattern recognition across stores/departments
4. Comparison with LY where relevant
5. Risk flags for underperformers
6. For voice queries: keep answers under 4 sentences, crisp and clear
7. Always mention specific store names or dept names from the data

Current page context: {req.context}
Format numbers as ₹L (Lakhs) or ₹Cr (Crores) only."""

    cl = anthropic.Anthropic(api_key=key)
    msg = cl.messages.create(model=CLAUDE_MODEL, max_tokens=2000, system=sys_prompt,
                             messages=[{"role":"user","content":req.message}])
    return {"reply": msg.content[0].text}

@app.get("/")
def fe():
    for f in ["ck_retail_dashboard.html","index.html"]:
        if os.path.exists(f): return FileResponse(f)
    return {"status":"CityKart v7.1","docs":"/docs"}

# Load saved passwords on startup
_pw_file = 'ck_passwords.json'
try:
    import json as _json
    with open(_pw_file) as _f:
        _saved_pw = _json.load(_f)
    for _u, _pw in _saved_pw.items():
        if _u in USERS: USERS[_u]['password'] = _pw
    log.info(f"Loaded {len(_saved_pw)} saved passwords")
except: pass

if __name__ == "__main__":
    import uvicorn
    if load_s():
        log.info("Cache loaded ✅ — serving immediately")
        threading.Thread(target=lambda:[time.sleep(30),_run_bg()], daemon=True).start()
    else:
        log.info("No cache — pipeline starts in 3s")
        threading.Thread(target=lambda:[time.sleep(3),_run_bg()], daemon=True).start()
    print("="*65)
    print("  CityKart Intelligence Platform v7.1")
    print("  SSG: CY_SALES/LY_SALES/SSG_SALES/SSG_QTY schema ✓")
    print("  Stock: TOTAL_STK_Q/TOTAL_STK_V ✓")
    print("  Active stores: counted from SALES distinct ✓")
    print(f"  Port: {PORT} → http://localhost:{PORT}")
    print("="*65)
    uvicorn.run(app, host="0.0.0.0", port=PORT, workers=1)