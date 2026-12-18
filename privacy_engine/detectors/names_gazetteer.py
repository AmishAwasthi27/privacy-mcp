"""
First-name gazetteer detector.

NER (spaCy sm) misses many person names in terse documents. Cue patterns
help but need a cue. This adds a high-precision lexical layer: a COMMON
first name immediately followed by a capitalised surname-shaped word.

Limits (honest): only names in this list (and cue-introduced names) are
caught by this layer; rare/unlisted first names rely on NER and cue
patterns. Ambiguous first names that are also common words (Mark, Grace,
Will, May...) are deliberately excluded to avoid mangling prose.
"""
from __future__ import annotations

import re

from .contextual_detector import ContextualEntity

_FIRST_NAMES = """
aarav aarush aditya advait ajay akash akshay amit amita amar anand ananya anil anjali ankit anna anshul anuj anusha arjun arnav aryan
asha ashish ashok atul ayaan bhavna bhavya chetan deepa deepak deepika dev devika dhruv divya farhan gaurav geeta gita gopal govind
hari harish harsh harshita hemant imran ishaan ishita jagdish jaya jayesh kabir kajal kamal kavita kiran kishore komal krishna kunal
lakshmi lalita lata madhav mahesh manish manoj meena meera mohan mohit mukesh nandini naveen neeraj neha nikhil nikita nilesh nisha
nitin pankaj paresh parth pooja prabhu pradeep prakash pranav prateek preeti priya priyanka puneet rahul raj rajesh rajiv rakesh ramesh
ranjit rashmi ravi reema rekha rishi ritu riya rohit rohan sachin sagar sahil sakshi sameer sandeep sanjay sanjana sapna sarita satish
saurabh shailesh shalini shankar sharmila shilpa shiv shreya shruti siddharth smita sneha sonia sonal srinivas subhash sudha sunil
sunita suresh sushma swati tanvi tarun tejas tushar uday uma vandana varun veena vijay vikas vikram vimal vinay vinod vishal vivek yash
yogesh zoya fatima aisha ayesha omar ali hassan hussain ibrahim khalid layla mariam mohammed muhammad yusuf zainab
james john robert michael william david richard joseph thomas charles christopher daniel matthew anthony donald steven paul andrew joshua
kenneth kevin brian george timothy ronald edward jason jeffrey ryan jacob gary nicholas eric jonathan stephen larry justin scott brandon
benjamin samuel gregory alexander patrick frank raymond jack dennis jerry tyler aaron jose adam nathan henry zachary douglas peter kyle
noah ethan jeremy walter christian keith roger terry austin sean gerald carl harold dylan arthur lawrence jordan jesse bryan billy bruce
mary patricia jennifer linda elizabeth barbara susan jessica sarah karen lisa nancy betty margaret sandra ashley kimberly emily donna
michelle carol amanda dorothy melissa deborah stephanie rebecca sharon laura cynthia kathleen amy angela shirley brenda emma olivia
sophia isabella charlotte amelia evelyn abigail harper madison natalie rachel samantha katherine christine debra janet catherine maria
heather diane ruth julie olga joyce virginia victoria kelly lauren christina joan evelyn judith megan andrea cheryl hannah jacqueline
martha gloria teresa sara janice marie julia kathryn
carlos juan luis miguel jorge pedro diego sofia lucia valentina camila gabriela isabel carmen
chen wei li ming jun hiroshi takeshi kenji yuki sakura akira hana mei lin jin hyun
ivan sergei dmitri natasha anastasia svetlana pavel andrei mikhail
pierre jean michel jacques francois luc sophie camille giuseppe marco luca matteo giulia francesca hans klaus jurgen heidi greta
""".split()
GAZETTEER = frozenset(n for n in _FIRST_NAMES)

# Title-case words that follow a first name but are NOT surnames.
_NOT_SURNAME = frozenset("""
Street Road Avenue Lane Nagar Colony Bank Account Statement Report Memo Invoice Receipt Payment Transfer Credit Debit Balance Total Amount
Savings Current Loan Card Number Mobile Phone Email Address Date Time Monday Tuesday Wednesday Thursday Friday Saturday Sunday January
February March April June July August September October November December Hospital Clinic University College School Department Office
Limited Ltd Inc Corp Company Services Solutions Systems Technologies Enterprises Trust Foundation Society Association Institute
Park Square Plaza Tower Towers Court Place Drive Way Boulevard Hall House Centre Center Hotel Restaurant Cafe Market Mall Station
Details Information Summary Overview Policy Claim Order Ticket Case Request Support Team Group Project Plan Fund Insurance
Consulting Consultants Consultancy Partners Holdings Industries Traders Trading Associates Logistics Motors Textiles Pharma Pharmacy Labs
Laboratories Studio Studios Agency Retail Stores Store Foods Food Bakery Electronics Construction Constructions Builders Exports Imports
Group Global International Digital Media Networks Network Software Hardware Security Finance Financial Capital Ventures Realty Properties
Travels Tours Transport Cargo Shipping Energy Power Steel Cement Chemicals Plastics Paper Printing Publishing Press News Times Daily
Gallery Museum Library Academy Institute Council Committee Board Authority Ministry Bureau Courier Cleaners Salon Spa Gym Fitness Dental
Care Health Healthcare Medical Wellness Diagnostics Hospitality Resorts Resort Inn Lodge Pub Bar Grill Kitchen Dairy Farms Farm Mills Works
Garage Autos Auto Cars Bikes Cycles Jewellers Jewelers Opticals Boutique Emporium Mart Bazaar Supermarket Hypermarket Exchange Brokers
""".split())

_PATTERN = re.compile(r"\b([A-Z][a-z]{1,})[ \t]+([A-Z][a-z]{2,})(?:[ \t]+([A-Z][a-z]{2,}))?\b")


_ALLCAPS = re.compile(r"\b([A-Z]{2,})[ \t]+([A-Z]{3,})\b")


def detect_known_names(text: str) -> list[ContextualEntity]:
    out: list[ContextualEntity] = []
    for m in _PATTERN.finditer(text):
        first = m.group(1)
        if first.lower() not in GAZETTEER:
            continue
        if m.group(2) in _NOT_SURNAME:
            continue
        end = m.end(2)
        # a third capitalised token that looks like a surname part (e.g. "Rao Naidu") is NOT
        # assumed — keep to two tokens to avoid swallowing following sentence words.
        out.append(ContextualEntity(entity_type="PERSON", text=text[m.start(1):end], start=m.start(1), end=end, matched_label="known first name"))
    for m in _ALLCAPS.finditer(text):
        if m.group(1).lower() in GAZETTEER and m.group(2).title() not in _NOT_SURNAME:
            out.append(ContextualEntity(entity_type="PERSON", text=m.group(0), start=m.start(), end=m.end(), matched_label="known first name (caps)"))
    return out
