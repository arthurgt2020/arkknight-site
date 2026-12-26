// [longitude, latitude] for the globe pins. The `region` of a weekly report is looked up here.
// A region that is missing simply gets no pin, and the build prints a reminder.
export const COUNTRIES: Record<string, [number, number]> = {
  UAE: [54, 24], 'United Arab Emirates': [54, 24], Singapore: [104, 1], Germany: [10, 51],
  'United Kingdom': [-2, 54], UK: [-2, 54], 'Saudi Arabia': [45, 23], India: [79, 22], Japan: [139, 36],
  Qatar: [51, 25], Kuwait: [48, 29], Bahrain: [50.5, 26], Oman: [57, 21], Jordan: [36, 31], Egypt: [30, 27],
  Israel: [35, 31], Iraq: [44, 33], Iran: [53, 32], Lebanon: [36, 34], Turkey: [35, 39], Türkiye: [35, 39],
  Pakistan: [70, 30], Bangladesh: [90, 24], 'Sri Lanka': [81, 7], China: [104, 35], 'Hong Kong': [114, 22],
  Taiwan: [121, 24], 'South Korea': [128, 36], Vietnam: [106, 16], Thailand: [101, 15], Malaysia: [102, 4],
  Indonesia: [113, -2], Philippines: [122, 13], Australia: [134, -25], 'New Zealand': [172, -42],
  France: [2, 47], Spain: [-4, 40], Portugal: [-8, 39.5], Italy: [12, 43], Switzerland: [8, 47], Austria: [14, 47.5],
  Netherlands: [5, 52], Belgium: [4.5, 50.7], Ireland: [-8, 53], Denmark: [10, 56], Norway: [9, 61], Sweden: [15, 62],
  Finland: [26, 64], Poland: [19, 52], Czechia: [15.5, 50], Romania: [25, 46], Greece: [22, 39], Ukraine: [31, 49],
  Russia: [60, 58], 'South Africa': [24, -29], Nigeria: [8, 10], Kenya: [38, 0], Morocco: [-6, 32],
  'United States': [-98, 39], USA: [-98, 39], Canada: [-106, 56], Mexico: [-102, 23], Brazil: [-52, -10],
  Argentina: [-64, -34], Chile: [-71, -33], Colombia: [-73, 4],
};
