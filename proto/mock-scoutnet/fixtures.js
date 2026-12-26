// Fixture people for the mock Scoutnet. Everything here is FAKE.
//
// Personnummer: 12 digits, born "1900-01-0x" with a deliberately WRONG Luhn check digit,
// so they can never collide with a real person. Dates of birth shown by the profile API
// are separate (children get dates relative to today so ages stay right).

function yearsAgo(years, extraDays = 0) {
  const d = new Date();
  d.setFullYear(d.getFullYear() - years);
  d.setDate(d.getDate() + extraDays);
  return d.toISOString().slice(0, 10);
}

const GROUPS = {
  999: { name: 'Testkåren Alfa', troops: { 5001: 'Spårarna', 5002: 'Upptäckarna' } },
  998: { name: 'Testkåren Beta', troops: { 5101: 'Äventyrarna' } },
};

// Barn 2 is "just under 18" by default: 18 years minus 30 days. Override with BARN2_DOB.
const BARN2_DOB = process.env.BARN2_DOB || yearsAgo(18, 30);

// member: false = exists as a person but is not a Scoutnet member (cannot log in).
function people() {
  return {
    'forelder-a': {
      first: 'Förälder', last: 'A', pnr: '190001010001', password: 'losenA',
      email: 'forelder.a@example.test', memberNo: 9100001, member: true, dob: '1980-01-01', sex: '2',
      group: 999, troop: 5001, groupRoles: { 121: 'nomination_committee' }, troopRoles: { 5001: { 11: 'leader' } },
      scouternaEmail: 'forelder.a@scout.example.test',
    },
    'forelder-b': {
      first: 'Förälder', last: 'B', pnr: '190001020002', password: 'losenB',
      email: 'forelder.b@example.test', memberNo: 9100002, member: true, dob: '1981-02-02', sex: '1',
      group: 999, troop: null, groupRoles: {}, troopRoles: {},
    },
    'forelder-c': {
      first: 'Förälder', last: 'C', pnr: '190001030003', password: 'losenC',
      email: 'forelder.c@example.test', memberNo: 9100003, member: false, dob: '1982-03-03', sex: '2',
      group: 998, troop: null, groupRoles: {}, troopRoles: {},
    },
    'ledare-d': {
      first: 'Ledare', last: 'D', pnr: '190001040004', password: 'losenD',
      email: 'ledare.d@example.test', memberNo: 9100004, member: true, dob: '1990-04-04', sex: '1',
      group: 998, troop: 5101, groupRoles: { 300: 'group_leader' }, troopRoles: { 5101: { 11: 'leader' } },
      scouternaEmail: 'ledare.d@scout.example.test',
    },
    'barn-1': {
      first: 'Barn', last: '1', pnr: '190001050005', password: 'losenBarn1',
      email: 'barn.1@example.test', memberNo: 9100005, member: true, dob: yearsAgo(11, -100), sex: '2',
      group: 999, troop: 5001, groupRoles: {}, troopRoles: {},
    },
    'barn-2': {
      first: 'Barn', last: '2', pnr: '190001060006', password: 'losenBarn2',
      email: 'barn.2@example.test', memberNo: 9100006, member: true, dob: BARN2_DOB, sex: '1',
      group: 999, troop: 5002, groupRoles: {}, troopRoles: {},
    },
    'barn-3': {
      first: 'Barn', last: '3', pnr: '190001070007', password: 'losenBarn3',
      email: 'barn.3@example.test', memberNo: 9100007, member: true, dob: yearsAgo(9, -50), sex: '2',
      group: 998, troop: 5101, groupRoles: {}, troopRoles: {},
    },
  };
}

// guardian key -> children keys (Scoutnet is the source of truth for this in the future)
const GUARDIANS = {
  'forelder-a': ['barn-1', 'barn-2'],
  'forelder-b': ['barn-2'],
  'forelder-c': ['barn-3'],
};

module.exports = { GROUPS, people, GUARDIANS };
