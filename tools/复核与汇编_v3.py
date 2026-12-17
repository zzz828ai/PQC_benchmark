"""只检查设计文档并汇编；不是密码算法、执行器或自动判分器。"""
from pathlib import Path
import re
from collections import Counter
from fractions import Fraction as F
import hashlib
import json

ROOT = Path(__file__).resolve().parent.parent
files = sorted((ROOT/'questions').glob('[0-9][0-9][0-9]-[0-9][0-9][0-9].md'))
questions = []
tracks, levels = Counter(), Counter()
for f in files:
    parts = re.split(r'(?m)^## PQC-(\d{3})[^\n]*\n', f.read_text(encoding='utf-8'))
    for i in range(1, len(parts), 2):
        n, body = int(parts[i]), parts[i+1]
        assert all(re.search(r'(?m)^'+str(k)+r'\.', body) for k in range(1,6)), n
        line = re.search(r'(?m)^5\..*', body).group()
        track = re.search(r'[；;。]\s*([REM])\b', line).group(1)
        level = re.search(r'难度分级[^易中难]*(易|中|难)', line).group(1)
        tracks[track] += 1
        levels[level] += 1
        score = re.search(r'(?ms)^4\.(.*?)^5\.', body).group(1)
        assert '分' in score, n  # 量规可仅列分项；不要求出现字面总分100
        questions.append(n)
assert sorted(questions) == list(range(1,121))
assert tracks == Counter(R=24,E=60,M=36)
assert len(questions) == len(set(questions))
checks = []
def check(name, condition):
    assert condition, name
    checks.append(name)
check('051 中心化及严格范数', [[(x+8)%17-8 for x in v] for v in [[0,4,13],[0,5,16],[12,1,2],[-12,22,17]]] == [[0,4,-4],[0,5,-1],[-5,1,2],[5,5,0]])
check('052 全域数量', 5**8 == 390625)
for s in range(3):
    outputs = [y+s for y in range(-2,3)]
    b = [z for z in outputs if abs(z)<=1]
    check('057 s='+str(s)+' 拒绝分布', b == ([-1,0,1] if s<2 else [0,1]))
    check('057 s='+str(s)+' 截断计数', [sum(max(-1,min(1,z))==a for z in outputs) for a in [-1,0,1]] == [[2,1,2],[1,1,3],[0,1,4]][s])
check('060 两个后验', F(1,4)/(F(1,2)+F(1,4))==F(1,3) and F(3,4)/(F(1,2)+F(3,4))==F(3,5))
for hx,k,expected in [('2d',2,[5,5]),('03',2,[3,0]),('0101',3,[1,0,4])]:
    bits = [(b>>j)&1 for b in bytes.fromhex(hx) for j in range(8)]
    check('065 '+hx, [sum(bits[3*i+j]*2**j for j in range(3)) for i in range(k)]==expected)
H = [[1,1,0,1,0],[0,1,1,0,1],[1,0,1,1,0]]
check('071 综合症', [''.join(str(sum(a*int(x) for a,x in zip(row,v))%2) for row in H) for v in ['10000','00010','10010','01100']]==['101','101','000','101'])
for s,expected in [([2,3],[0,-2,-3]),([1,3],[1,1,-1])]:
    As = [sum(x*y for x,y in zip(row,s)) for row in [[1,2],[3,1],[2,4]]]
    check('072 '+str(s), [(b-a+8)%17-8 for a,b in zip(As,[8,7,13])]==expected)
for v,z,norm in [([-1,2,2],[-1,0,2],9),([-2,4,4],[-2,0,4],36),([F(-1,2),1,1],[F(-1,2),0,1],F(9,4)),([2,1,1],[0,0,1],6)]:
    B = [[5,0,0],[0,5,0],[2,1,1]]
    check('076 '+str(v), [sum(z[i]*B[i][j] for i in range(3)) for j in range(3)]==v and sum(x*x for x in v)==norm)
check('078 预算成功率', 1-F(7,10)**4==F(7599,10000) and 1-F(9,10)**4==F(3439,10000) and 1-F(7,10)**4>1-F(9,10)**10)
check('080 三轴资源', 35+10==45 and 35+10+10==55 and 30+10==40)
check('100 多重比较阈值', F(5,100)/4==F(125,10000) and F(5,100)/10==F(5,1000))
check('111 分母', F(12,20)==F(3,5) and F(14,20)==F(7,10))
check('112 CPU与内存', 2*20+4*15==100 and 2*20+2*10==60 and 4+3==7)
check('113 配对成本', sum([5,10,5,30])==50 and sum([10,20,10,20])==60)
check('115 交互', 80-50-55+40==15 and 65-50-55+40==0)
items = [(4,9),(3,8),(2,3),(1,2)]
feasible=[]
for mask in range(16):
    subset=[i for i in range(4) if mask>>i&1]
    cost=sum(items[i][0] for i in subset)
    risk=sum(items[i][1] for i in subset)
    if cost<=5 and not (1 in subset and 2 in subset): feasible.append((risk,subset))
check('116 唯一最优', [s for r,s in feasible if r==max(x[0] for x in feasible)]==[[0,3]])
check('118 关键路径', 2+4+2+1==9)
manifest = [{'file':f.name,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()} for f in files]
report = {'status':'design-only; not execution validation','questions':len(questions),'tracks':dict(tracks),'difficulty_design_labels':dict(levels),'checks_passed':checks,'limits':['未自动验证逐题评分加总；新增051–120量规由案头逐项核算','未完成全库双人语义复核、执行器、参考路径实跑、错误提交校准或模型试测','母稿含答案及私有初始化，不可直接投递候选智能体'],'source_manifest':manifest}
(ROOT/'results'/'16_结构与数值复核结果.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
header = '# PQC-120 v3 完整评测方母稿\n\n版本：v3.0-design-complete-01。\n\n**内部设计稿，包含参考答案、私有初始化和答案性评分锚点，不得直接投递候选智能体。**\n\n120题正文已完成；结构检查和部分精确数值复算不等于执行验证。实际执行器、材料包、参考路径实跑、评分校准与模型试测尚未完成。\n\n'
sections = [ROOT/'docs'/'00_改进版框架与发布门槛.md',ROOT/'docs'/'03_逐题改造清单.md']+files
(ROOT/'questions'/'PQC120_v3_完整评测方母稿.md').write_text(header+'\n\n---\n\n'.join(f.read_text(encoding='utf-8') for f in sections),encoding='utf-8')
print(json.dumps({'questions':len(questions),'tracks':dict(tracks),'difficulty':dict(levels),'exact_checks_passed':len(checks),'deliverables':['15_PQC120_v3_完整评测方母稿.md','16_结构与数值复核结果.json']},ensure_ascii=False))
